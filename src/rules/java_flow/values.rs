//! HTML-mode value rules of the Java flow interpreter: numbers, class names and cookies the
//! servlet builds itself cannot carry markup. See `docs/precision.md`.

use super::*;

impl<'a> Interp<'a> {
    /// HTML mode: whether this call yields a value that cannot carry markup
    /// whatever its inputs are (a number, a boolean, a class name), or a
    /// getter of a locally built cookie whose parts are all constants.
    pub(super) fn returns_non_html(
        &self,
        node: Node<'a>,
        name: &str,
        obj: Option<Node<'a>>,
        args: &[Val],
        env: &Env,
    ) -> bool {
        let Some(o) = obj else {
            return false;
        };
        // `Integer.parseInt(..)`, `Float.toString(..)`, `Boolean.valueOf(..)`: every
        // static method of a numeric wrapper returns a number or its text.
        if self.is_static_type_ref(o, env)
            && NON_HTML_STATIC_TYPES.contains(&self.text(o).rsplit('.').next().unwrap_or(""))
        {
            return true;
        }
        // `x.getClass().getName()`: a class name is an identifier, not markup.
        if CLASS_NAME_METHODS.contains(&name)
            && (o.kind() == "class_literal"
                || (o.kind() == "method_invocation"
                    && o.child_by_field_name("name")
                        .is_some_and(|n| self.text(n) == "getClass")))
        {
            return true;
        }
        // JDK methods that return a primitive. A method of that name declared in
        // the scanned file may return text, so it keeps its own analysis.
        if NON_HTML_RETURNING_METHODS.contains(&name) && !self.method_declared_in_file(name) {
            return true;
        }
        // A cookie built here from constants: its name and value are those
        // constants, provided nothing else can reach the object.
        if COOKIE_GETTERS.contains(&name)
            && args.is_empty()
            && o.kind() == "identifier"
            && env.contains_key(&cookie_marker(self.text(o)))
            && self.only_cookie_calls_on(node, self.text(o))
        {
            return true;
        }
        false
    }

    pub(super) fn method_declared_in_file(&self, name: &str) -> bool {
        let mut found = false;
        walk(self.root, &mut |n| {
            if !found
                && n.kind() == "method_declaration"
                && n.child_by_field_name("name")
                    .is_some_and(|x| self.text(x) == name)
            {
                found = true;
            }
        });
        found
    }

    /// Every mention of `var` in the method around `at` is a constant-safe
    /// cookie accessor or `addCookie(var)`, so no helper, alias or `setValue`
    /// can have changed what the cookie holds.
    fn only_cookie_calls_on(&self, at: Node<'a>, var: &str) -> bool {
        let mut cur = at;
        let method = loop {
            match cur.kind() {
                "method_declaration" | "constructor_declaration" => break cur,
                _ => match cur.parent() {
                    Some(p) => cur = p,
                    None => return false,
                },
            }
        };
        let mut ok = true;
        walk(method, &mut |n| {
            if !ok || n.kind() != "identifier" || self.text(n) != var {
                return;
            }
            let Some(p) = n.parent() else {
                return;
            };
            let fine = match p.kind() {
                "variable_declarator" => p.child_by_field_name("name") == Some(n),
                "method_invocation" => {
                    if p.child_by_field_name("object") == Some(n) {
                        p.child_by_field_name("name")
                            .is_some_and(|m| COOKIE_SAFE_CALLS.contains(&self.text(m)))
                    } else {
                        p.child_by_field_name("name")
                            .is_some_and(|m| self.text(m) == "addCookie")
                    }
                }
                "argument_list" => p
                    .parent()
                    .filter(|c| c.kind() == "method_invocation")
                    .and_then(|c| c.child_by_field_name("name"))
                    .is_some_and(|m| self.text(m) == "addCookie"),
                _ => false,
            };
            if !fine {
                ok = false;
            }
        });
        ok
    }
}

/// Key under which the environment remembers that a local is a cookie built in
/// this method from constant-safe arguments (HTML mode only).
pub(super) fn cookie_marker(name: &str) -> String {
    format!("\u{0}cookie:{name}")
}

/// Key under which the environment remembers that a local is an array that
/// was created empty (HTML mode only).
pub(super) fn array_marker(name: &str) -> String {
    format!("\u{0}array:{name}")
}

/// Key under which the environment remembers that a local or parameter was
/// declared with a type that cannot hold markup (HTML mode only).
pub(super) fn non_html_marker(name: &str) -> String {
    format!("\u{0}non-html:{name}")
}

/// Declared types whose values are numbers or booleans: whatever is assigned,
/// the compiler has converted it, so writing it to a response cannot inject
/// markup. `char`, `String` and arrays are not in the list.
pub(super) fn is_non_html_type(ty: &str) -> bool {
    matches!(
        ty.trim(),
        "int"
            | "long"
            | "short"
            | "byte"
            | "float"
            | "double"
            | "boolean"
            | "Integer"
            | "Long"
            | "Short"
            | "Byte"
            | "Float"
            | "Double"
            | "Boolean"
            | "BigInteger"
            | "BigDecimal"
    )
}

/// Types whose static methods return a number, a boolean or their text.
pub(super) const NON_HTML_STATIC_TYPES: &[&str] = &[
    "Integer",
    "Long",
    "Short",
    "Byte",
    "Float",
    "Double",
    "Boolean",
    "BigInteger",
    "BigDecimal",
];

pub(super) const CLASS_NAME_METHODS: &[&str] = &[
    "getName",
    "getSimpleName",
    "getCanonicalName",
    "getTypeName",
    "getPackageName",
];

/// JDK methods that return a primitive whatever the receiver or arguments.
pub(super) const NON_HTML_RETURNING_METHODS: &[&str] = &[
    "length",
    "size",
    "hashCode",
    "indexOf",
    "lastIndexOf",
    "compareTo",
    "compareToIgnoreCase",
    "ordinal",
    "intValue",
    "longValue",
    "doubleValue",
    "floatValue",
    "shortValue",
    "byteValue",
    "booleanValue",
    "equals",
    "equalsIgnoreCase",
    "isEmpty",
    "startsWith",
    "endsWith",
    "contains",
    "matches",
    "nextInt",
    "nextLong",
    "nextDouble",
    "nextFloat",
    "nextBoolean",
    "nextGaussian",
    "currentTimeMillis",
    "nanoTime",
];

/// Only the name and value: the path and domain can be set from request data.
pub(super) const COOKIE_GETTERS: &[&str] = &["getName", "getValue"];

/// Cookie calls that neither change the name or value nor let the object
/// escape.
pub(super) const COOKIE_SAFE_CALLS: &[&str] = &[
    "getName",
    "getValue",
    "getPath",
    "getDomain",
    "getComment",
    "getMaxAge",
    "getSecure",
    "isHttpOnly",
    "setSecure",
    "setHttpOnly",
    "setMaxAge",
    "setPath",
    "setDomain",
    "setComment",
    "setVersion",
];
