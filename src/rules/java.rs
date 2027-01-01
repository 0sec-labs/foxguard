use std::sync::OnceLock;

use regex::Regex;

use crate::impl_rule;
use crate::rules::common::{
    confidence_for_hops, get_source_line, hardcoded_secret_re, is_secret_value_long_enough,
    looks_like_secret_value, make_finding, make_finding_from_offsets, walk_tree,
};
use crate::rules::java_deser;
use crate::rules::java_flow;
use crate::rules::java_pathguard;
use crate::rules::java_scope;
use crate::rules::java_sink_args::{file_path_arg, url_target_arg, writer_reaches_response};
use crate::rules::java_sql_text;
use crate::rules::java_taint;
use crate::{Finding, Language, Severity};

// ─── Static regex helpers (compiled once) ────────────────────────────────────

fn java_sql_methods_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(executeQuery|execute|executeUpdate|executeLargeUpdate|addBatch|prepareStatement|prepareCall|createQuery|createNativeQuery)$",
        )
            .expect("static Java SQL method regex should compile")
    })
}

fn java_cors_wildcard_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"allowedOrigins\s*\(\s*"\*"\s*\)"#)
            .expect("static Java CORS regex should compile")
    })
}

/// Normalize a declared type to its simple base name, stripping generics and
/// package qualifiers (e.g. `java.io.ObjectInputStream` -> `ObjectInputStream`,
/// `List<String>` -> `List`).
pub(crate) fn type_text_base(t: &str) -> String {
    let t = t.trim();
    let base = t.split('<').next().unwrap_or(t).trim();
    base.rsplit('.').next().unwrap_or(base).trim().to_string()
}

/// Given a `csrf(...)` method-invocation node, return true if the CSRF
/// protection is being disabled, either as `csrf().disable()` (the csrf() call
/// is the receiver/object of a sibling `.disable()` invocation) or as
/// `csrf(c -> c.disable())` (a `disable` invocation appears within the csrf()
/// call's arguments).
fn csrf_chain_disables(csrf_node: tree_sitter::Node, src: &str) -> bool {
    // Case A: csrf(...).disable() — parent is a method_invocation named
    // `disable` whose `object` is this csrf node.
    if let Some(parent) = csrf_node.parent() {
        if parent.kind() == "method_invocation" {
            if let Some(pname) = parent.child_by_field_name("name") {
                if &src[pname.byte_range()] == "disable" {
                    if let Some(pobj) = parent.child_by_field_name("object") {
                        if pobj.id() == csrf_node.id() {
                            return true;
                        }
                    }
                }
            }
        }
    }
    // Case B: csrf(c -> c.disable()) — a `disable` invocation inside the args.
    if let Some(args) = csrf_node.child_by_field_name("arguments") {
        if invokes_named_method(args, "disable", src) {
            return true;
        }
    }
    false
}

/// True if any descendant of `node` is a `method_invocation` whose name is
/// `method`.
fn invokes_named_method(node: tree_sitter::Node, method: &str, src: &str) -> bool {
    if node.kind() == "method_invocation" {
        if let Some(name) = node.child_by_field_name("name") {
            if &src[name.byte_range()] == method {
                return true;
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if invokes_named_method(child, method, src) {
            return true;
        }
    }
    false
}

/// Walk down the `object` chain from a method invocation to its root receiver
/// and decide whether it is a Spring `HttpSecurity` builder.
///
/// Recognizes:
///   * a root identifier whose declared type is `HttpSecurity`,
///   * a root identifier conventionally named `http` / `httpSecurity`,
///   * any receiver text mentioning `HttpSecurity` (e.g. a cast or a
///     fluent return like `httpSecurity.authorizeHttpRequests(...)`).
fn chain_root_is_http_security(node: tree_sitter::Node, src: &str) -> bool {
    // Descend through `object` fields to the base receiver.
    let mut current = node;
    while let Some(obj) = current.child_by_field_name("object") {
        current = obj;
    }
    let root_text = src[current.byte_range()].trim();
    if root_text.contains("HttpSecurity") {
        return true;
    }
    // Bare identifier root: check declared type and conventional names.
    if current.kind() == "identifier" {
        if crate::rules::java_scope::declared_type_at(current, root_text, src)
            .is_some_and(|ty| ty == "HttpSecurity")
        {
            return true;
        }
        if root_text == "http" || root_text == "httpSecurity" {
            return true;
        }
    }
    false
}

/// True if an annotation node's simple name equals `name` (ignores any
/// package qualifier such as `@org.springframework.web.bind.annotation.CrossOrigin`).
fn annotation_name_is(node: tree_sitter::Node, name: &str, src: &str) -> bool {
    if let Some(name_node) = node.child_by_field_name("name") {
        let text = &src[name_node.byte_range()];
        return text == name || text.rsplit('.').next() == Some(name);
    }
    false
}

/// For an `@CrossOrigin(...)` annotation node, return true only when the
/// `origins` parameter is exactly a single wildcard string literal (`"*"`).
///
/// Handles both the named form `@CrossOrigin(origins = "*")` and the positional
/// shorthand `@CrossOrigin("*")` (where the single value maps to `origins`).
/// Arrays such as `{"*"}`, specific origins, and any other value return false.
fn cross_origin_value_is_wildcard(node: tree_sitter::Node, src: &str) -> bool {
    let Some(args) = node.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let mut found_named_origins = false;
    let mut positional_value: Option<tree_sitter::Node> = None;
    for child in args.children(&mut cursor) {
        match child.kind() {
            "element_value_pair" => {
                let key = child.child_by_field_name("key");
                let value = child.child_by_field_name("value");
                if let (Some(key), Some(value)) = (key, value) {
                    if &src[key.byte_range()] == "origins" {
                        found_named_origins = true;
                        if value_is_single_wildcard(value, src) {
                            return true;
                        }
                    }
                }
            }
            // A bare value (positional argument) — `@CrossOrigin("*")`.
            "string_literal" | "array_initializer" => {
                positional_value = Some(child);
            }
            _ => {}
        }
    }
    // Positional shorthand only applies when there is no explicit `origins =`.
    if !found_named_origins {
        if let Some(value) = positional_value {
            return value_is_single_wildcard(value, src);
        }
    }
    false
}

/// True if `node` is exactly the string literal `"*"` (not an array, not any
/// other string).
fn value_is_single_wildcard(node: tree_sitter::Node, src: &str) -> bool {
    node.kind() == "string_literal" && src[node.byte_range()].trim() == "\"*\""
}

/// Check if a node is a literal (string_literal, number, null, boolean, etc.).
pub(crate) fn is_literal(node: tree_sitter::Node) -> bool {
    matches!(
        node.kind(),
        "string_literal"
            | "character_literal"
            | "decimal_integer_literal"
            | "hex_integer_literal"
            | "octal_integer_literal"
            | "binary_integer_literal"
            | "decimal_floating_point_literal"
            | "hex_floating_point_literal"
            | "true"
            | "false"
            | "null_literal"
    )
}

// ─── Rule 1: no-sql-injection ───────────────────────────────────────────────

pub struct NoSqlInjection;

impl_rule! {
    NoSqlInjection,
    id = "java/no-sql-injection",
    severity = Severity::Critical,
    cwe = Some("CWE-89"),
    description = "Potential SQL injection via string concatenation in query method",
    language = Language::Java,
    fn check(_self, source, tree) {

        let mut findings = Vec::new();
        let sql_methods = java_sql_methods_re();

        walk_tree(tree.root_node(), source, &mut |node, src| {
            if node.kind() != "method_invocation" {
                return;
            }
            let Some(name) = node.child_by_field_name("name") else {
                return;
            };
            let name_text = &src[name.byte_range()];
            let jdbc_or_jpa = sql_methods.is_match(name_text)
                && (name_text != "execute" || java_taint::is_plausible_jdbc_execute(node, src));
            if !jdbc_or_jpa && !java_taint::is_jdbc_template_sql_call(node, src) {
                return;
            }
            // Only the SQL text (the first argument) matters: later arguments are
            // row mappers, result classes, flags or values bound to `?`.
            let Some(sql) = crate::rules::java_primitives::args_of(node).into_iter().next() else {
                return;
            };
            if java_sql_text::is_dynamic_sql(sql, src) {
                findings.push(make_finding(
                    _self.id(),
                    _self.severity(),
                    _self.cwe(),
                    "SQL query built with string concatenation — use parameterized queries or prepared statements",
                    node,
                    src,
                ));
            }
        });
        findings

    }
}

// ─── Rule 2: no-command-injection ───────────────────────────────────────────

pub struct NoCommandInjection;

impl_rule! {
    NoCommandInjection,
    id = "java/no-command-injection",
    severity = Severity::Critical,
    cwe = Some("CWE-78"),
    description = "Potential command injection via Runtime.exec or ProcessBuilder with dynamic input",
    language = Language::Java,
    fn check(_self, source, tree) {

        let mut findings = Vec::new();

        walk_tree(tree.root_node(), source, &mut |node, src| {
            // Runtime.getRuntime().exec(variable)
            if node.kind() == "method_invocation" {
                if let Some(name) = node.child_by_field_name("name") {
                    let name_text = &src[name.byte_range()];
                    if name_text == "exec" {
                        if let Some(obj) = node.child_by_field_name("object") {
                            let obj_text = &src[obj.byte_range()];
                            if obj_text.contains("getRuntime()") || obj_text.contains("Runtime") {
                                if let Some(args) = node.child_by_field_name("arguments") {
                                    if let Some(first_arg) = args.named_child(0) {
                                        if !is_literal(first_arg)
                                            && !java_flow::sink_args_safe(node, src, false, &[])
                                        {
                                            findings.push(make_finding(
                                                _self.id(),
                                                _self.severity(),
                                                _self.cwe(),
                                                "Runtime.exec() called with dynamic argument — risk of command injection",
                                                node,
                                                src,
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // new ProcessBuilder(variable)
            if node.kind() == "object_creation_expression" {
                if let Some(type_node) = node.child_by_field_name("type") {
                    let type_text = &src[type_node.byte_range()];
                    if type_text == "ProcessBuilder" {
                        if let Some(args) = node.child_by_field_name("arguments") {
                            if let Some(first_arg) = args.named_child(0) {
                                if !is_literal(first_arg)
                                    && !java_flow::sink_args_safe(node, src, false, &[])
                                {
                                    findings.push(make_finding(
                                        _self.id(),
                                        _self.severity(),
                                        _self.cwe(),
                                        "ProcessBuilder created with dynamic argument — risk of command injection",
                                        node,
                                        src,
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        });
        findings

    }
}

// ─── Rule 3: no-unsafe-deserialization ──────────────────────────────────────

pub struct NoUnsafeDeserialization;

impl_rule! {
    NoUnsafeDeserialization,
    id = "java/no-unsafe-deserialization",
    severity = Severity::Critical,
    cwe = Some("CWE-502"),
    description = "Unsafe deserialization can lead to remote code execution",
    language = Language::Java,
    fn check(_self, source, tree) {

        let mut findings = Vec::new();

        walk_tree(tree.root_node(), source, &mut |node, src| {
            if node.kind() == "method_invocation" {
                if let Some(name) = node.child_by_field_name("name") {
                    let name_text = &src[name.byte_range()];

                    // ObjectInputStream.readObject() or XMLDecoder.readObject()
                    if matches!(name_text, "readObject" | "readUnshared") {
                        if let Some(obj) = node.child_by_field_name("object") {
                            let obj_text = &src[obj.byte_range()];
                            // Receiver references the dangerous type directly (e.g.
                            // `new ObjectInputStream(is).readObject()` or
                            // `objectInputStream.readObject()`), or it's a bare
                            // identifier whose declared type is one of the unsafe
                            // deserialization classes.
                            let receiver_is_unsafe = obj_text.contains("ObjectInputStream")
                                || obj_text.contains("XMLDecoder")
                                || java_scope::declared_type_at(node, obj_text, src)
                                    .map(|ty| {
                                        let ty = ty.as_str();
                                        ty == "ObjectInputStream"
                                            || ty == "XMLDecoder"
                                            || java_deser::is_same_file_ois_subclass(
                                                tree.root_node(),
                                                src,
                                                ty,
                                            )
                                    })
                                    .unwrap_or(false)
                                || (obj.kind() == "object_creation_expression"
                                    && obj.child_by_field_name("type").is_some_and(|t| {
                                        java_deser::is_same_file_ois_subclass(
                                            tree.root_node(),
                                            src,
                                            &src[t.byte_range()],
                                        )
                                    }));
                            if receiver_is_unsafe
                                && !java_deser::ois_receiver_is_filtered(
                                    node,
                                    src,
                                    tree.root_node(),
                                )
                            {
                                findings.push(make_finding(
                                    _self.id(),
                                    _self.severity(),
                                    _self.cwe(),
                                    "readObject() on untrusted data can lead to remote code execution — use allowlist-based deserialization",
                                    node,
                                    src,
                                ));
                            }
                        }
                    }

                    // Yaml.load() (not safeLoad); a Yaml built with a SafeConstructor
                    // only instantiates plain types.
                    if matches!(name_text, "load" | "loadAll" | "loadAs") {
                        if let Some(obj) = node.child_by_field_name("object") {
                            let obj_text = &src[obj.byte_range()];
                            let yaml_receiver = obj_text.contains("Yaml")
                                || obj_text.contains("yaml")
                                || java_scope::declared_type_at(node, obj_text, src).is_some_and(|t| t == "Yaml");
                            if yaml_receiver && !java_deser::yaml_receiver_is_safe(node, src) {
                                findings.push(make_finding(
                                    _self.id(),
                                    _self.severity(),
                                    _self.cwe(),
                                    "Yaml.load() deserializes arbitrary objects — use Yaml.safeLoad() or a safe constructor",
                                    node,
                                    src,
                                ));
                            }
                        }
                    }
                }
            }
        });
        findings

    }
}

// ─── Rule 4: no-ssrf ───────────────────────────────────────────────────────

pub struct NoSsrf;

impl_rule! {
    NoSsrf,
    id = "java/no-ssrf",
    severity = Severity::High,
    cwe = Some("CWE-918"),
    description = "Potential SSRF via URL or RestTemplate with dynamic input",
    language = Language::Java,
    fn check(_self, source, tree) {

        let mut findings = Vec::new();

        walk_tree(tree.root_node(), source, &mut |node, src| {
            // new URL(variable)
            if node.kind() == "object_creation_expression" {
                if let Some(type_node) = node.child_by_field_name("type") {
                    let type_text = &src[type_node.byte_range()];
                    if type_text == "URL" {
                        if let Some(args) = node.child_by_field_name("arguments") {
                            if url_target_arg(args, src).is_some() {
                                findings.push(make_finding(
                                    _self.id(),
                                    _self.severity(),
                                    _self.cwe(),
                                    "new URL() with dynamic argument — validate and allowlist target hosts to prevent SSRF",
                                    node,
                                    src,
                                ));
                            }
                        }
                    }
                }
            }

            // RestTemplate.getForObject(variable, ...)
            if node.kind() == "method_invocation" {
                if let Some(name) = node.child_by_field_name("name") {
                    let name_text = &src[name.byte_range()];
                    if name_text == "getForObject"
                        || name_text == "getForEntity"
                        || name_text == "postForObject"
                        || name_text == "postForEntity"
                        || name_text == "exchange"
                    {
                        if let Some(obj) = node.child_by_field_name("object") {
                            let obj_text = &src[obj.byte_range()];
                            // Require an actual RestTemplate receiver: a direct
                            // `new RestTemplate()...`, a receiver whose text
                            // contains `RestTemplate`, or a bare identifier whose
                            // declared type is exactly `RestTemplate`. Generic
                            // `*Template` receivers (e.g. `jdbcTemplate`,
                            // `myTemplate`) are not flagged.
                            let receiver_is_rest_template = obj_text.contains("RestTemplate")
                                || obj_text == "restTemplate"
                                || crate::rules::java_scope::declared_type_at(obj, obj_text, src)
                                    .is_some_and(|ty| ty == "RestTemplate");
                            if receiver_is_rest_template {
                                if let Some(args) = node.child_by_field_name("arguments") {
                                    if let Some(first_arg) = args.named_child(0) {
                                        if !is_literal(first_arg) {
                                            findings.push(make_finding(
                                                _self.id(),
                                                _self.severity(),
                                                _self.cwe(),
                                                "RestTemplate called with dynamic URL — validate and allowlist target hosts to prevent SSRF",
                                                node,
                                                src,
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
        findings

    }
}

// ─── Rule 5: no-path-traversal ──────────────────────────────────────────────

pub struct NoPathTraversal;

impl_rule! {
    NoPathTraversal,
    id = "java/no-path-traversal",
    severity = Severity::High,
    cwe = Some("CWE-22"),
    description = "Potential path traversal via dynamic file path",
    language = Language::Java,
    fn check(_self, source, tree) {

        let mut findings = Vec::new();

        walk_tree(tree.root_node(), source, &mut |node, src| {
            // new File(variable), new FileInputStream(variable)
            if node.kind() == "object_creation_expression" {
                if let Some(type_node) = node.child_by_field_name("type") {
                    let type_text = &src[type_node.byte_range()];
                    if type_text == "File" || type_text == "FileInputStream" {
                        if let Some(args) = node.child_by_field_name("arguments") {
                            if file_path_arg(args, src).is_some()
                                && !java_pathguard::sink_is_guarded(node, src)
                            {
                                findings.push(make_finding(
                                    _self.id(),
                                    _self.severity(),
                                    _self.cwe(),
                                    &format!(
                                        "new {}() with dynamic path — sanitize input to prevent path traversal",
                                        type_text
                                    ),
                                    node,
                                    src,
                                ));
                            }
                        }
                    }
                }
            }

            // Paths.get(variable)
            if node.kind() == "method_invocation" {
                if let Some(name) = node.child_by_field_name("name") {
                    let name_text = &src[name.byte_range()];
                    if name_text == "get" {
                        if let Some(obj) = node.child_by_field_name("object") {
                            let obj_text = &src[obj.byte_range()];
                            if obj_text == "Paths" || obj_text == "Path" {
                                if let Some(args) = node.child_by_field_name("arguments") {
                                    if let Some(first_arg) = args.named_child(0) {
                                        if !is_literal(first_arg) && !java_pathguard::sink_is_guarded(node, src) {
                                            findings.push(make_finding(
                                                _self.id(),
                                                _self.severity(),
                                                _self.cwe(),
                                                "Paths.get() with dynamic path — sanitize input to prevent path traversal",
                                                node,
                                                src,
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
        findings

    }
}

// Rule 6, java/no-weak-crypto, lives in java_primitives.rs (WeakCipher) next to
// java/weak-hash, which took over the MessageDigest half of it.

// ─── Rule: pq-vulnerable-crypto ───────────────────────────────────────────

/// Classify a Java algorithm string as quantum-vulnerable.
/// Returns (algo_label, canonical_algo, default_replacement) or None if not PQ-vulnerable.
/// `canonical_algo` is the normalized CBOM algorithm name (e.g. "RSA", "ECDSA", "DH").
fn classify_java_pq_algo(algo: &str) -> Option<(&'static str, &'static str, &'static str)> {
    // Exact matches for KeyPairGenerator / KeyAgreement / KeyFactory.
    // PQ-safe algorithms (ML-KEM/ML-DSA/SLH-DSA and the draft FN-DSA / HQC
    // standards) are intentionally absent from this table and therefore skipped.
    match algo {
        "RSA" => return Some(("RSA", "RSA", "General use (FIPS category III): X25519MLKEM768 hybrid KEM (or HQC for code-based diversity, draft) for encryption, ML-DSA-65 (FIPS 204) / FN-DSA (FIPS 206, draft) with hybrid cert chains for signatures. CNSA 2.0 / NSS: ML-KEM-1024 for key establishment, ML-DSA-87 for signatures (Java JEP 527).")),
        "EC" | "ECDSA" => return Some(("ECDSA/EC", "ECDSA", "General use (FIPS category III): ML-DSA-65 (FIPS 204) or FN-DSA (FIPS 206, draft) for smaller signatures, with hybrid cert chains. CNSA 2.0 / NSS: ML-DSA-87 for signatures (Java JEP 527).")),
        "DSA" => return Some(("DSA", "DSA", "General use (FIPS category III): ML-DSA-65 (FIPS 204) or FN-DSA (FIPS 206, draft) for smaller signatures, with hybrid cert chains. CNSA 2.0 / NSS: ML-DSA-87 for signatures (Java JEP 527).")),
        "DH" | "DiffieHellman" => return Some(("DH", "DH", "General use (FIPS category III): X25519MLKEM768 hybrid KEM (FIPS 203), or HQC (code-based diversity hedge, draft) as a non-lattice alternative. CNSA 2.0 / NSS: ML-KEM-1024 for key establishment (Java JEP 527).")),
        "ECDH" => return Some(("ECDH", "ECDH", "General use (FIPS category III): X25519MLKEM768 hybrid KEM (FIPS 203), or HQC (code-based diversity hedge, draft) as a non-lattice alternative. CNSA 2.0 / NSS: ML-KEM-1024 for key establishment (Java JEP 527).")),
        "Ed25519" => return Some(("Ed25519", "Ed25519", "General use (FIPS category III): ML-DSA-65 (FIPS 204) or FN-DSA (FIPS 206, draft) for smaller signatures, with hybrid cert chains. CNSA 2.0 / NSS: ML-DSA-87 for signatures (Java JEP 527).")),
        "Ed448" => return Some(("Ed448", "Ed448", "General use (FIPS category III): ML-DSA-65 (FIPS 204) or FN-DSA (FIPS 206, draft) for smaller signatures, with hybrid cert chains. CNSA 2.0 / NSS: ML-DSA-87 for signatures (Java JEP 527).")),
        "EdDSA" => return Some(("EdDSA", "Ed25519", "General use (FIPS category III): ML-DSA-65 (FIPS 204) or FN-DSA (FIPS 206, draft) for smaller signatures, with hybrid cert chains. CNSA 2.0 / NSS: ML-DSA-87 for signatures (Java JEP 527).")),
        "X25519" => return Some(("X25519", "X25519", "General use (FIPS category III): X25519MLKEM768 hybrid KEM (FIPS 203), or HQC (code-based diversity hedge, draft). CNSA 2.0 / NSS: ML-KEM-1024 for key establishment (Java JEP 527).")),
        "X448" => return Some(("X448", "X448", "General use (FIPS category III): X25519MLKEM768 hybrid KEM (FIPS 203), or HQC (code-based diversity hedge, draft). CNSA 2.0 / NSS: ML-KEM-1024 for key establishment (Java JEP 527).")),
        "XDH" => return Some(("XDH", "X25519", "General use (FIPS category III): X25519MLKEM768 hybrid KEM (FIPS 203), or HQC (code-based diversity hedge, draft). CNSA 2.0 / NSS: ML-KEM-1024 for key establishment (Java JEP 527).")),
        _ => {}
    }
    // Non-exact matches need case-insensitive comparison
    let upper = algo.to_uppercase();
    // RSA cipher modes: "RSA/ECB/PKCS1Padding", "RSA/ECB/OAEPWithSHA-256..."
    if upper.starts_with("RSA/") || upper.starts_with("RSA_") {
        return Some(("RSA", "RSA", "General use (FIPS category III): X25519MLKEM768 hybrid KEM (or HQC for code-based diversity, draft) for encryption, ML-DSA-65 (FIPS 204) / FN-DSA (FIPS 206, draft) with hybrid cert chains for signatures. CNSA 2.0 / NSS: ML-KEM-1024 for key establishment, ML-DSA-87 for signatures (Java JEP 527)."));
    }
    // Signature combos: "SHA256withRSA", "SHA384withECDSA", "SHA256withDSA".
    // The PQ-safe exclusions below ensure future hybrid names containing the
    // substring "DSA" (e.g. "ML-DSA", "SLH-DSA", "FN-DSA") or the code-based
    // KEM "HQC" are not misclassified.
    if upper.contains("WITHRSA") {
        return Some((
            "RSA",
            "RSA",
            "General use (FIPS category III): ML-DSA-65 (FIPS 204) or FN-DSA (FIPS 206, draft) for smaller signatures, with hybrid cert chains. CNSA 2.0 / NSS: ML-DSA-87 for signatures (Java JEP 527).",
        ));
    }
    if upper.contains("WITHECDSA") {
        return Some((
            "ECDSA",
            "ECDSA",
            "General use (FIPS category III): ML-DSA-65 (FIPS 204) or FN-DSA (FIPS 206, draft) for smaller signatures, with hybrid cert chains. CNSA 2.0 / NSS: ML-DSA-87 for signatures (Java JEP 527).",
        ));
    }
    if upper.contains("WITHDSA")
        && !upper.contains("ML-DSA")
        && !upper.contains("SLH-DSA")
        && !upper.contains("FN-DSA")
        && !upper.contains("HQC")
    {
        return Some((
            "DSA",
            "DSA",
            "General use (FIPS category III): ML-DSA-65 (FIPS 204) or FN-DSA (FIPS 206, draft) for smaller signatures, with hybrid cert chains. CNSA 2.0 / NSS: ML-DSA-87 for signatures (Java JEP 527).",
        ));
    }
    None
}

pub struct PqVulnerableCrypto;

impl_rule! {
    PqVulnerableCrypto,
    id = "java/pq-vulnerable-crypto",
    severity = Severity::Low,
    cwe = Some("CWE-327"),
    description = "Use of quantum-vulnerable cryptographic algorithm (RSA/EC/DSA/DH/Ed25519/X25519)",
    language = Language::Java,
    // CNSA 2.0 class: web/cloud (exclusive-use 2033).
    cnsa2_deadline = "2033",
    fn check(_self, source, tree) {

        let mut findings = Vec::new();

        walk_tree(tree.root_node(), source, &mut |node, src| {
            if node.kind() == "method_invocation" {
                if let Some(name) = node.child_by_field_name("name") {
                    let name_text = &src[name.byte_range()];
                    if name_text == "getInstance" {
                        if let Some(obj) = node.child_by_field_name("object") {
                            let obj_text = &src[obj.byte_range()];
                            if obj_text == "KeyPairGenerator"
                                || obj_text == "KeyAgreement"
                                || obj_text == "Signature"
                                || obj_text == "Cipher"
                                || obj_text == "KeyFactory"
                            {
                                if let Some(args) = node.child_by_field_name("arguments") {
                                    if let Some(first_arg) = args.named_child(0) {
                                        let arg_text = &src[first_arg.byte_range()];
                                        let inner = arg_text.trim_matches('"');
                                        let (algo, canonical_algo, replacement) = match classify_java_pq_algo(inner) {
                                            Some(v) => v,
                                            None => return,
                                        };
                                        let replacement = if obj_text == "KeyAgreement" {
                                            "General use (FIPS category III): X25519MLKEM768 hybrid KEM (FIPS 203), or HQC (code-based diversity hedge, draft) as a non-lattice alternative. CNSA 2.0 / NSS: ML-KEM-1024 for key establishment (Java JEP 527)."
                                        } else if obj_text == "Signature" {
                                            "General use (FIPS category III): ML-DSA-65 (FIPS 204) or FN-DSA (FIPS 206, draft) for smaller signatures, with hybrid cert chains. CNSA 2.0 / NSS: ML-DSA-87 for signatures (Java JEP 527)."
                                        } else {
                                            replacement
                                        };
                                        let mut f = make_finding(
                                            _self.id(),
                                            _self.severity(),
                                            _self.cwe(),
                                            &format!(
                                                "{}.getInstance({}) uses quantum-vulnerable {} — migrate to {}",
                                                obj_text, arg_text, algo, replacement
                                            ),
                                            node,
                                            src,
                                        );
                                        f.tags = vec!["PQ".into()];
                                        f.crypto_algorithm = Some(canonical_algo.to_string());
                                        findings.push(f);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
        findings

    }
}

// ─── Rule: pq-ready-crypto (informational) ────────────────────────────────

pub struct PqReadyCrypto;

impl_rule! {
    PqReadyCrypto,
    id = "java/pq-ready-crypto",
    severity = Severity::Low,
    cwe = None,
    description = "Post-quantum / hybrid cryptographic algorithm in use (ML-KEM, ML-DSA, SLH-DSA, FN-DSA, HQC, or hybrid KEM)",
    language = Language::Java,
    fn check(_self, source, _tree) {
        crate::rules::pq::pq_ready_findings(_self.id(), source, _self.language())
    }
}

/// True when a string literal's contents look like a configuration or
/// property *key* (the name of a secret) rather than a secret value:
/// a dotted lower-case key (`db.password`, `app.secret-key`), an
/// upper-case environment-variable name (`DB_PASSWORD`), or a Spring/Ant
/// style `${placeholder}` reference. Real secrets almost always carry digits,
/// mixed case or symbols in a shape these patterns do not accept.
fn looks_like_property_key(value: &str) -> bool {
    static DOTTED: OnceLock<Regex> = OnceLock::new();
    static ENV: OnceLock<Regex> = OnceLock::new();
    static PLACEHOLDER: OnceLock<Regex> = OnceLock::new();
    let dotted = DOTTED.get_or_init(|| {
        Regex::new(r"^[a-z][a-z_-]*(\.[a-z][a-z_-]*)+$").expect("dotted key regex compiles")
    });
    let env =
        ENV.get_or_init(|| Regex::new(r"^[A-Z][A-Z]*(_[A-Z]+)+$").expect("env key regex compiles"));
    let placeholder = PLACEHOLDER.get_or_init(|| {
        Regex::new(r"^\$\{[A-Za-z0-9_.:-]+\}$").expect("placeholder regex compiles")
    });
    dotted.is_match(value) || env.is_match(value) || placeholder.is_match(value)
}

/// Reject literal values that are not plausible secrets (property keys,
/// URLs, paths, prose).
fn is_plausible_java_secret(value: &str) -> bool {
    looks_like_secret_value(value) && !looks_like_property_key(value)
}

// ─── Rule 7: no-hardcoded-secret ────────────────────────────────────────────

pub struct NoHardcodedSecret;

impl_rule! {
    NoHardcodedSecret,
    id = "java/no-hardcoded-secret",
    severity = Severity::High,
    cwe = Some("CWE-798"),
    description = "Hardcoded secret or credential detected",
    language = Language::Java,
    fn check_with_context(_self, source, tree, ctx) {

        let mut findings = Vec::new();
        let secret_pattern = hardcoded_secret_re();

        walk_tree(tree.root_node(), source, &mut |node, src| {
            // variable_declarator: String password = "hardcoded";
            if node.kind() == "variable_declarator" {
                if let Some(name_node) = node.child_by_field_name("name") {
                    let name = &src[name_node.byte_range()];
                    if secret_pattern.is_match(name) {
                        if let Some(value) = node.child_by_field_name("value") {
                            if value.kind() == "string_literal" {
                                let val = &src[value.byte_range()];
                                let inner = val.trim_matches('"');
                                if is_plausible_java_secret(inner)
                                    && is_secret_value_long_enough(inner, ctx.secret_thresholds) {
                                    findings.push(make_finding(
                                        _self.id(),
                                        _self.severity(),
                                        _self.cwe(),
                                        &format!(
                                            "Hardcoded secret in '{}' — use environment variables or a secret manager",
                                            name
                                        ),
                                        node,
                                        src,
                                    ));
                                }
                            }
                        }
                    }
                }
            }

            // Assignment: password = "hardcoded";
            if node.kind() == "assignment_expression" {
                if let Some(left) = node.child_by_field_name("left") {
                    let left_text = &src[left.byte_range()];
                    if secret_pattern.is_match(left_text) {
                        if let Some(right) = node.child_by_field_name("right") {
                            if right.kind() == "string_literal" {
                                let val = &src[right.byte_range()];
                                let inner = val.trim_matches('"');
                                if is_plausible_java_secret(inner)
                                    && is_secret_value_long_enough(inner, ctx.secret_thresholds) {
                                    findings.push(make_finding(
                                        _self.id(),
                                        _self.severity(),
                                        _self.cwe(),
                                        &format!(
                                            "Hardcoded secret in '{}' — use environment variables or a secret manager",
                                            left_text.trim()
                                        ),
                                        node,
                                        src,
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        });
        findings

    }
}

// ─── Rule 8: no-xxe ────────────────────────────────────────────────────────

pub struct NoXxe;

impl_rule! {
    NoXxe,
    id = "java/no-xxe",
    severity = Severity::High,
    cwe = Some("CWE-611"),
    description = "XML parser created without disabling external entities (XXE)",
    language = Language::Java,
    fn check(_self, source, tree) {

        let mut findings = Vec::new();
        walk_tree(tree.root_node(), source, &mut |node, source| {
            let Some(kind) = xxe_creation_kind(node, source) else { return };
            if !java_taint::xxe_creation_unhardened(node, source) {
                return;
            }
            findings.push(make_finding(
                _self.id(),
                _self.severity(),
                _self.cwe(),
                &format!("{kind} created without a complete XXE fix — disable DOCTYPE (disallow-doctype-decl), set SUPPORT_DTD=false or ACCESS_EXTERNAL_DTD=\"\" on this same object"),
                node,
                source,
            ));
        });
        findings

    }
}

/// The XML parser object a node creates, when it is one `java/no-xxe` judges:
/// a JAXP/StAX factory `newInstance()`, `XMLReaderFactory.createXMLReader()`
/// or `new SAXReader()` / `new SAXBuilder()`.
fn xxe_creation_kind(node: tree_sitter::Node<'_>, source: &str) -> Option<&'static str> {
    const FACTORIES: &[&str] = &[
        "DocumentBuilderFactory",
        "SAXParserFactory",
        "XMLInputFactory",
        "TransformerFactory",
        "SchemaFactory",
    ];
    let text = |n: tree_sitter::Node<'_>| source.get(n.byte_range()).unwrap_or("");
    match node.kind() {
        "method_invocation" => {
            let name = text(node.child_by_field_name("name")?);
            let receiver = text(node.child_by_field_name("object")?);
            let last = receiver.rsplit('.').next().unwrap_or("");
            if matches!(name, "newInstance" | "newFactory") {
                FACTORIES.iter().find(|f| **f == last).copied()
            } else if name == "createXMLReader" && last == "XMLReaderFactory" {
                Some("XMLReader")
            } else {
                None
            }
        }
        "object_creation_expression" => {
            let ty = text(node.child_by_field_name("type")?);
            let ty = ty.rsplit('.').next().unwrap_or("");
            matches!(ty, "SAXReader" | "SAXBuilder").then_some("XML reader")
        }
        _ => None,
    }
}

// ─── Rule 9: spring-csrf-disabled ───────────────────────────────────────────

pub struct SpringCsrfDisabled;

impl_rule! {
    SpringCsrfDisabled,
    id = "java/spring-csrf-disabled",
    severity = Severity::High,
    cwe = Some("CWE-352"),
    description = "Spring Security CSRF protection is disabled",
    language = Language::Java,
    fn check(_self, source, tree) {

        let mut findings = Vec::new();

        // Flag `http.csrf().disable()` / `http.csrf(c -> c.disable())` only when
        // the builder chain is rooted in a verified Spring `HttpSecurity`
        // instance. This avoids flagging unrelated `disable()` calls such as
        // `myCsrfHelper(config.disable())`.
        walk_tree(tree.root_node(), source, &mut |node, src| {
            if node.kind() != "method_invocation" {
                return;
            }
            let Some(name) = node.child_by_field_name("name") else {
                return;
            };
            // Only consider `csrf(...)` invocations — the structural anchor of
            // the Spring Security DSL.
            if &src[name.byte_range()] != "csrf" {
                return;
            }
            // The csrf(...) call must be part of a chain that disables it:
            // either `http.csrf().disable()` (csrf() is the receiver of a
            // `.disable()` call) or `http.csrf(c -> c.disable())` (a `disable`
            // call appears inside the csrf(...) arguments).
            let disabled = csrf_chain_disables(node, src);
            if !disabled {
                return;
            }
            // Verify the chain root is an HttpSecurity instance.
            if !chain_root_is_http_security(node, src) {
                return;
            }
            findings.push(make_finding(
                _self.id(),
                _self.severity(),
                _self.cwe(),
                "CSRF protection is disabled — enable CSRF unless this is a stateless API with token auth",
                node,
                src,
            ));
        });

        findings

    }
}

// ─── Rule 10: no-xss ──────────────────────────────────────────────────────

pub struct NoXss;

impl_rule! {
    NoXss,
    id = "java/no-xss",
    severity = Severity::High,
    cwe = Some("CWE-79"),
    description = "Potential XSS via direct write of user input to HTTP response",
    language = Language::Java,
    fn check(_self, source, tree) {

        let mut findings = Vec::new();

        walk_tree(tree.root_node(), source, &mut |node, src| {
            if node.kind() == "method_invocation" {
                if let Some(name) = node.child_by_field_name("name") {
                    let name_text = &src[name.byte_range()];
                    if matches!(
                        name_text,
                        "write" | "println" | "print" | "format" | "printf"
                    ) {
                        if let Some(obj) = node.child_by_field_name("object") {
                            let obj_text = &src[obj.byte_range()];
                            // Match response.getWriter().write/println, out.write/println,
                            // or PrintWriter.write/println
                            let named_writer = obj_text == "out"
                                || obj_text == "writer"
                                || obj_text == "pw"
                                || obj_text.contains("PrintWriter");
                            if obj_text.contains("getWriter()")
                                || (named_writer
                                    && writer_reaches_response(
                                        obj,
                                        src,
                                        tree.root_node(),
                                    ))
                            {
                                if let Some(args) = node.child_by_field_name("arguments") {
                                    // `format`/`printf` interpolate every argument, so any
                                    // dynamic one can inject markup; the other sinks write
                                    // their first argument.
                                    let is_format = matches!(name_text, "format" | "printf");
                                    let dynamic_arg = if is_format {
                                        let mut cursor = args.walk();
                                        let found = args.named_children(&mut cursor).find(|a| {
                                            !is_literal(*a) && !is_encoded_or_constant_output(*a, src)
                                        });
                                        found
                                    } else {
                                        args.named_child(0).filter(|a| {
                                            !is_literal(*a) && !is_encoded_or_constant_output(*a, src)
                                        })
                                    };
                                    if let Some(_first_arg) = dynamic_arg {
                                        // Flag if an argument is not a pure literal
                                        // (i.e. it's a variable, concatenation, method call, etc.)
                                        if !java_flow::sink_args_safe(node, src, true, &[])
                                        {
                                            let mut f = make_finding(
                                                _self.id(),
                                                _self.severity(),
                                                _self.cwe(),
                                                "User input written directly to HTTP response — risk of XSS",
                                                node,
                                                src,
                                            );
                                            f.fix_suggestion = Some("HTML-encode user input before writing to response: use OWASP Java Encoder or StringEscapeUtils.escapeHtml4()".to_string());
                                            findings.push(f);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
        findings

    }
}

/// Output-encoding methods (OWASP ESAPI / Java Encoder, Commons Text and
/// Lang, Spring `HtmlUtils`) whose result is safe to write into a response.
const HTML_ENCODER_METHODS: &[&str] = &[
    "encodeForHTML",
    "encodeForHTMLAttribute",
    "encodeForJavaScript",
    "encodeForCSS",
    "encodeForURL",
    "forHtml",
    "forHtmlContent",
    "forHtmlAttribute",
    "forJavaScript",
    "forCssString",
    "escapeHtml",
    "escapeHtml3",
    "escapeHtml4",
    "escapeXml",
    "escapeXml10",
    "escapeXml11",
    "escapeEcmaScript",
    "escapeJavaScript",
    "htmlEscape",
];

/// Java primitive/boxed numeric and boolean types whose string representation
/// contains only digits, signs, decimal points, or `true`/`false` — never HTML markup.
fn is_non_markup_java_type(ty: &str) -> bool {
    matches!(
        ty,
        "int"
            | "long"
            | "short"
            | "byte"
            | "double"
            | "float"
            | "boolean"
            | "Integer"
            | "Long"
            | "Short"
            | "Byte"
            | "Double"
            | "Float"
            | "Boolean"
    )
}

/// True when every operand of `node` is a literal, a primitive/boxed numeric or
/// boolean value, or a call to a known output encoder, so the written value
/// cannot carry markup.
fn is_encoded_or_constant_output(node: tree_sitter::Node, src: &str) -> bool {
    match node.kind() {
        "parenthesized_expression" => node
            .named_child(0)
            .is_some_and(|inner| is_encoded_or_constant_output(inner, src)),
        "binary_expression" => {
            node.child_by_field_name("operator")
                .is_some_and(|op| &src[op.byte_range()] == "+")
                && node
                    .child_by_field_name("left")
                    .is_some_and(|n| is_encoded_or_constant_output(n, src))
                && node
                    .child_by_field_name("right")
                    .is_some_and(|n| is_encoded_or_constant_output(n, src))
        }
        "identifier" => {
            let name = &src[node.byte_range()];
            crate::rules::java_scope::declared_type_at_strict(node, name, src)
                .is_some_and(|ty| is_non_markup_java_type(&ty))
        }
        "array_access" => node
            .child_by_field_name("array")
            .filter(|a| a.kind() == "identifier")
            .is_some_and(|a| {
                let name = &src[a.byte_range()];
                crate::rules::java_scope::declared_type_at_strict(a, name, src)
                    .and_then(|ty| ty.strip_suffix("[]").map(|s| s.trim().to_string()))
                    .is_some_and(|elem_ty| is_non_markup_java_type(&elem_ty))
            }),
        "method_invocation" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| &src[n.byte_range()])
                .unwrap_or("");
            HTML_ENCODER_METHODS.contains(&name)
                || crate::rules::java_sink_args::is_digits_only_call(node, src)
        }
        _ => is_literal(node),
    }
}

// ─── Rule 12: hardcoded-crypto-algorithm ───────────────────────────────────

pub struct HardcodedCryptoAlgorithm;

impl_rule! {
    HardcodedCryptoAlgorithm,
    id = "java/hardcoded-crypto-algorithm",
    severity = Severity::Low,
    cwe = Some("CWE-327"),
    description = "Hardcoded algorithm string in crypto API call hinders crypto agility",
    language = Language::Java,
    // CNSA 2.0 class: web/cloud (exclusive-use 2033).
    cnsa2_deadline = "2033",
    fn check(_self, source, tree) {

        let mut findings = Vec::new();
        let crypto_classes = [
            "Cipher",
            "MessageDigest",
            "Signature",
            "KeyPairGenerator",
            "KeyAgreement",
            "KeyFactory",
            "SecretKeyFactory",
            "KeyGenerator",
            "Mac",
            "AlgorithmParameters",
        ];

        walk_tree(tree.root_node(), source, &mut |node, src| {
            if node.kind() == "method_invocation" {
                if let Some(name) = node.child_by_field_name("name") {
                    let name_text = &src[name.byte_range()];
                    if name_text == "getInstance" {
                        if let Some(obj) = node.child_by_field_name("object") {
                            let obj_text = &src[obj.byte_range()];
                            if crypto_classes.contains(&obj_text) {
                                if let Some(args) = node.child_by_field_name("arguments") {
                                    if let Some(first_arg) = args.named_child(0) {
                                        if first_arg.kind() == "string_literal" {
                                            let arg_text = &src[first_arg.byte_range()];
                                            let inner = arg_text.trim_matches('"');
                                            // Skip weak algorithms — java/no-weak-crypto owns those.
                                            let upper = inner.to_uppercase();
                                            if upper == "MD5"
                                                || upper == "SHA-1"
                                                || upper.starts_with("SHA1")
                                                || upper == "DES"
                                                || upper == "DESEDE"
                                                || upper == "RC2"
                                                || upper == "RC4"
                                                || upper == "BLOWFISH"
                                                || upper.contains("ECB")
                                            {
                                                return;
                                            }
                                            findings.push(make_finding(
                                                _self.id(),
                                                _self.severity(),
                                                _self.cwe(),
                                                &format!(
                                                    "{}.getInstance(\"{}\") uses a hardcoded algorithm — externalize to configuration for crypto agility",
                                                    obj_text, inner
                                                ),
                                                node,
                                                src,
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
        findings

    }
}

// ─── Rule 11: spring-cors-permissive ────────────────────────────────────────

pub struct SpringCorsPermissive;

impl_rule! {
    SpringCorsPermissive,
    id = "java/spring-cors-permissive",
    severity = Severity::Medium,
    cwe = Some("CWE-942"),
    description = "Permissive CORS configuration allows any origin",
    language = Language::Java,
    fn check(_self, source, tree) {

        let mut findings = Vec::new();

        // allowedOrigins("*")
        let wildcard_pattern = java_cors_wildcard_re();
        for matched in wildcard_pattern.find_iter(source) {
            findings.push(make_finding_from_offsets(
                _self.id(),
                _self.severity(),
                _self.cwe(),
                "allowedOrigins(\"*\") permits any origin — restrict to trusted domains",
                source,
                matched.start(),
                matched.end(),
            ));
        }

        // @CrossOrigin with a wildcard origin or no origin restriction.
        walk_tree(tree.root_node(), source, &mut |node, src| {
            // Bare `@CrossOrigin` (no args) defaults to allowing all origins.
            if node.kind() == "marker_annotation" {
                if annotation_name_is(node, "CrossOrigin", src) {
                    findings.push(make_finding(
                        _self.id(),
                        _self.severity(),
                        _self.cwe(),
                        "@CrossOrigin with wildcard origin — restrict to trusted domains",
                        node,
                        src,
                    ));
                }
                return;
            }
            if node.kind() == "annotation" && annotation_name_is(node, "CrossOrigin", src) {
                // Flag only when the `origins` value is exactly the single
                // wildcard string literal "*". An array (`{"*"}`), a specific
                // origin, or a non-string value is not flagged here.
                if cross_origin_value_is_wildcard(node, src) {
                    findings.push(make_finding(
                        _self.id(),
                        _self.severity(),
                        _self.cwe(),
                        "@CrossOrigin with wildcard origin — restrict to trusted domains",
                        node,
                        src,
                    ));
                }
            }
        });
        findings

    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Java taint rules
// ═══════════════════════════════════════════════════════════════════════════

struct JavaTaintRuleMeta<'a> {
    rule_id: &'a str,
    severity: Severity,
    cwe: Option<&'a str>,
    fix_suggestion: Option<&'a str>,
    format_description: fn(&str, &str) -> String,
}

fn java_taint_sql_injection_desc(src: &str, sink: &str) -> String {
    format!("{src} reaches {sink} — untrusted input can inject SQL")
}

fn java_taint_command_injection_desc(src: &str, sink: &str) -> String {
    format!("{src} reaches {sink} — untrusted input can inject OS commands")
}

fn java_taint_path_traversal_desc(src: &str, sink: &str) -> String {
    format!("{src} reaches {sink} — untrusted input can read or write files outside the intended directory")
}

fn java_taint_argument_injection_desc(src: &str, sink: &str) -> String {
    format!("{src} reaches {sink} — untrusted input can be read as an option of the fixed program (argument injection)")
}

fn java_taint_ldap_injection_desc(src: &str, sink: &str) -> String {
    format!("{src} reaches {sink} — untrusted input can alter the LDAP query")
}

fn java_taint_xpath_injection_desc(src: &str, sink: &str) -> String {
    format!("{src} reaches {sink} — untrusted input can alter the XPath query")
}

fn java_taint_ssrf_desc(src: &str, sink: &str) -> String {
    format!("{src} reaches {sink} — untrusted input can drive server-side request forgery")
}

fn java_taint_unsafe_deserialization_desc(src: &str, sink: &str) -> String {
    format!("{src} reaches {sink} — untrusted input can trigger unsafe deserialization")
}

fn java_taint_trust_boundary_desc(src: &str, sink: &str) -> String {
    format!("{src} reaches {sink} — unvalidated request data is stored in the trusted session")
}

// --- expression-language, JNDI and log injection (issue #642) ---

fn java_taint_expression_language_injection_desc(src: &str, sink: &str) -> String {
    format!("{src} reaches {sink} — untrusted input can run arbitrary code through the expression evaluator")
}

fn java_taint_jndi_injection_desc(src: &str, sink: &str) -> String {
    format!("{src} reaches {sink} — untrusted input can steer a JNDI lookup to an attacker-controlled server")
}

fn java_taint_log_injection_desc(src: &str, sink: &str) -> String {
    format!("{src} reaches {sink} — untrusted input with CR/LF can forge log entries")
}

// --- end expression-language, JNDI and log injection ---

fn java_taint_xxe_desc(src: &str, sink: &str) -> String {
    format!("{src} reaches {sink} — untrusted XML can read local files or reach internal hosts through external entities")
}

fn java_taint_xss_desc(src: &str, sink: &str) -> String {
    format!(
        "{src} reaches {sink} — untrusted input can inject script into the page (reflected XSS)"
    )
}

fn java_taint_open_redirect_desc(src: &str, sink: &str) -> String {
    format!("{src} reaches {sink} — untrusted input can send users to an attacker-chosen site")
}

fn java_taint_meta(rule_id: &str) -> Option<JavaTaintRuleMeta<'static>> {
    match rule_id {
        // XXE, reflected XSS and open redirect (see `java_taint/guards.rs`).
        "java/taint-xxe" => Some(JavaTaintRuleMeta {
            rule_id: "java/taint-xxe",
            severity: Severity::High,
            cwe: Some("CWE-611"),
            fix_suggestion: Some(
                "On the factory that created the parser, set disallow-doctype-decl to true (or FEATURE_SECURE_PROCESSING plus ACCESS_EXTERNAL_DTD set to the empty string) before parsing untrusted XML",
            ),
            format_description: java_taint_xxe_desc,
        }),
        "java/taint-xss" => Some(JavaTaintRuleMeta {
            rule_id: "java/taint-xss",
            severity: Severity::High,
            cwe: Some("CWE-79"),
            fix_suggestion: Some(
                "HTML-encode request data before writing it to the response (OWASP Encode.forHtml, StringEscapeUtils.escapeHtml4, HtmlUtils.htmlEscape) or render it through an auto-escaping template",
            ),
            format_description: java_taint_xss_desc,
        }),
        "java/taint-open-redirect" => Some(JavaTaintRuleMeta {
            rule_id: "java/taint-open-redirect",
            severity: Severity::Medium,
            cwe: Some("CWE-601"),
            fix_suggestion: Some(
                "Redirect only to a fixed path or to a target found in an allow-list; reject request values that are not in it before redirecting",
            ),
            format_description: java_taint_open_redirect_desc,
        }),
        "java/taint-sql-injection" => Some(JavaTaintRuleMeta {
            rule_id: "java/taint-sql-injection",
            severity: Severity::Critical,
            cwe: Some("CWE-89"),
            fix_suggestion: Some(
                "Use parameterized queries or PreparedStatement placeholders instead of concatenating request input into SQL",
            ),
            format_description: java_taint_sql_injection_desc,
        }),
        "java/taint-command-injection" => Some(JavaTaintRuleMeta {
            rule_id: "java/taint-command-injection",
            severity: Severity::Critical,
            cwe: Some("CWE-78"),
            fix_suggestion: Some(
                "Avoid invoking shell commands with request-controlled data; pass fixed executable names and validated argument arrays",
            ),
            format_description: java_taint_command_injection_desc,
        }),
        "java/taint-argument-injection" => Some(JavaTaintRuleMeta {
            rule_id: "java/taint-argument-injection",
            severity: Severity::Medium,
            cwe: Some("CWE-88"),
            fix_suggestion: Some(
                "Do not pass request data to a command-line tool as an argument; use a fixed argument list, validate against an allowlist, or end the options with `--`",
            ),
            format_description: java_taint_argument_injection_desc,
        }),
        "java/taint-path-traversal" => Some(JavaTaintRuleMeta {
            rule_id: "java/taint-path-traversal",
            severity: Severity::High,
            cwe: Some("CWE-22"),
            fix_suggestion: Some(
                "Do not build file paths from request data; map a request value to a fixed file through an allowlist or a generated identifier",
            ),
            format_description: java_taint_path_traversal_desc,
        }),
        "java/taint-ldap-injection" => Some(JavaTaintRuleMeta {
            rule_id: "java/taint-ldap-injection",
            severity: Severity::High,
            cwe: Some("CWE-90"),
            fix_suggestion: Some(
                "Pass request values as filter arguments (search(name, \"(uid={0})\", new Object[] { value }, controls)) instead of concatenating them into the filter",
            ),
            format_description: java_taint_ldap_injection_desc,
        }),
        "java/taint-xpath-injection" => Some(JavaTaintRuleMeta {
            rule_id: "java/taint-xpath-injection",
            severity: Severity::High,
            cwe: Some("CWE-643"),
            fix_suggestion: Some(
                "Bind request values through an XPathVariableResolver and a $name variable instead of concatenating them into the expression",
            ),
            format_description: java_taint_xpath_injection_desc,
        }),
        "java/taint-ssrf" => Some(JavaTaintRuleMeta {
            rule_id: "java/taint-ssrf",
            severity: Severity::High,
            cwe: Some("CWE-918"),
            fix_suggestion: Some("Validate outbound URLs against an allowlist of permitted hosts"),
            format_description: java_taint_ssrf_desc,
        }),
        "java/taint-unsafe-deserialization" => Some(JavaTaintRuleMeta {
            rule_id: "java/taint-unsafe-deserialization",
            severity: Severity::Critical,
            cwe: Some("CWE-502"),
            fix_suggestion: Some(
                "Avoid Java native deserialization for request data; use a safe data format and explicit schema validation",
            ),
            format_description: java_taint_unsafe_deserialization_desc,
        }),
        "java/taint-trust-boundary" => Some(JavaTaintRuleMeta {
            rule_id: "java/taint-trust-boundary",
            severity: Severity::Medium,
            cwe: Some("CWE-501"),
            fix_suggestion: Some(
                "Validate or normalise request data before storing it in the session, and keep untrusted values out of attribute names",
            ),
            format_description: java_taint_trust_boundary_desc,
        }),
        // --- expression-language, JNDI and log injection (issue #642) ---
        "java/taint-expression-language-injection" => Some(JavaTaintRuleMeta {
            rule_id: "java/taint-expression-language-injection",
            severity: Severity::Critical,
            cwe: Some("CWE-917"),
            fix_suggestion: Some(
                "Never build an expression from request data; bind values as variables, or evaluate with a SimpleEvaluationContext (SpEL) and a fixed expression",
            ),
            format_description: java_taint_expression_language_injection_desc,
        }),
        "java/taint-jndi-injection" => Some(JavaTaintRuleMeta {
            rule_id: "java/taint-jndi-injection",
            severity: Severity::High,
            cwe: Some("CWE-74"),
            fix_suggestion: Some(
                "Map the request value to a fixed JNDI name through an allow-list before the lookup, or check it against a constant prefix such as java:comp/env/",
            ),
            format_description: java_taint_jndi_injection_desc,
        }),
        "java/taint-log-injection" => Some(JavaTaintRuleMeta {
            rule_id: "java/taint-log-injection",
            severity: Severity::Medium,
            cwe: Some("CWE-117"),
            fix_suggestion: Some(
                "Strip or escape CR and LF before logging request data (replaceAll(\"[\\r\\n]\", \"_\") or StringEscapeUtils.escapeJava); parameterised logging alone does not do this",
            ),
            format_description: java_taint_log_injection_desc,
        }),
        // --- end expression-language, JNDI and log injection ---
        _ => None,
    }
}

fn map_java_taint_finding(
    meta: &JavaTaintRuleMeta<'_>,
    source: &str,
    finding: java_taint::TaintFinding,
) -> Finding {
    Finding {
        rule_id: meta.rule_id.to_string(),
        severity: meta.severity,
        cwe: meta.cwe.map(|s| s.to_string()),
        description: (meta.format_description)(
            &finding.source_description,
            &finding.sink_description,
        ),
        file: String::new(),
        line: finding.sink_line,
        column: finding.sink_column,
        end_line: finding.sink_end_line,
        end_column: finding.sink_end_column,
        snippet: get_source_line(source, finding.sink_start_byte),
        source_line: Some(finding.source_line),
        source_description: Some(finding.source_description),
        sink_line: Some(finding.sink_line),
        sink_description: Some(finding.sink_description),
        fix_suggestion: meta.fix_suggestion.map(|s| s.to_string()),
        sink_start_byte: Some(finding.sink_start_byte),
        sink_end_byte: Some(finding.sink_end_byte),
        confidence: confidence_for_hops(finding.hops),
        taint_hops: Some(finding.hops),
        tags: vec![],
        crypto_algorithm: None,
        cnsa2_deadline: None,
        dep_name: None,
        dep_version: None,
        dep_ecosystem: None,
        dep_purl: None,
        dep_vulnerability_id: None,
        dep_fixed_version: None,
        dep_source: None,
        dep_vulnerability_severity: None,
        dep_path: vec![],
        crypto_material: None,
    }
}

/// Run every enabled Java taint rule over `tree`.
///
/// Intra-file findings come from [`java_taint::analyze_tree`]. When the
/// scanner supplied pass-1 cross-file summaries plus same-package sibling
/// paths (multi-file Java scan), a second pass resolves helper-method calls
/// to those summaries and emits cross-file findings. See `java_taint.rs`
/// for the (name-based) resolution scope.
pub fn run_java_taint_batched(
    source: &str,
    tree: &tree_sitter::Tree,
    ctx: &crate::rules::FileContext<'_>,
    enabled_rule_ids: &std::collections::HashSet<&str>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let rule_specs = java_taint::java_taint_rule_specs();
    for (rule_id, spec) in &rule_specs {
        if !enabled_rule_ids.contains(rule_id) {
            continue;
        }
        let Some(meta) = java_taint_meta(rule_id) else {
            continue;
        };
        let raw = java_taint::analyze_tree(tree.root_node(), source, spec, None);
        for finding in raw {
            if java_taint::finding_belongs_to(rule_id, &finding) {
                findings.push(map_java_taint_finding(&meta, source, finding));
            }
        }
    }

    // Cross-file resolution: only when pass-1 summaries and same-package
    // sibling paths are both available (i.e. a multi-file Java scan).
    if let (Some(summaries), Some(paths)) = (
        ctx.cross_file_summaries,
        ctx.java_same_package_paths.as_ref(),
    ) {
        let allowed: std::collections::HashSet<String> =
            enabled_rule_ids.iter().map(|id| id.to_string()).collect();
        let enabled_specs: Vec<(&str, java_taint::TaintSpec)> = rule_specs
            .iter()
            .filter(|(id, _)| enabled_rule_ids.contains(id))
            .map(|(id, spec)| (*id, spec.clone()))
            .collect();
        let cross = java_taint::CrossFileInfo {
            same_package_paths: paths,
            summaries,
            allowed_rule_ids: &allowed,
        };
        let raw = java_taint::extract_cross_file_findings(
            tree.root_node(),
            source,
            &enabled_specs,
            &cross,
        );
        for finding in raw {
            let Some(rule_id) = finding.rule_id_hint.as_deref() else {
                continue;
            };
            let Some(meta) = java_taint_meta(rule_id) else {
                continue;
            };
            findings.push(map_java_taint_finding(&meta, source, finding));
        }
    }

    findings
}

fn run_java_taint_single(
    rule_id: &str,
    source: &str,
    tree: &tree_sitter::Tree,
    spec: &java_taint::TaintSpec,
) -> Vec<Finding> {
    let Some(meta) = java_taint_meta(rule_id) else {
        return Vec::new();
    };
    let raw = java_taint::analyze_tree(tree.root_node(), source, spec, None);
    raw.into_iter()
        .filter(|finding| java_taint::finding_belongs_to(rule_id, finding))
        .map(|finding| map_java_taint_finding(&meta, source, finding))
        .collect()
}

pub struct TaintSqlInjection;

impl_rule! {
    TaintSqlInjection,
    id = "java/taint-sql-injection",
    severity = Severity::Critical,
    cwe = Some("CWE-89"),
    description = "Untrusted Java servlet or Spring input reaches SQL query sink",
    language = Language::Java,
    fn check(_self, source, tree) {
        let spec = java_taint::java_taint_rule_specs()
            .into_iter()
            .find(|(id, _)| *id == _self.id())
            .map(|(_, spec)| spec)
            .unwrap_or_default();
        run_java_taint_single(_self.id(), source, tree, &spec)
    }
}

pub struct TaintCommandInjection;

impl_rule! {
    TaintCommandInjection,
    id = "java/taint-command-injection",
    severity = Severity::Critical,
    cwe = Some("CWE-78"),
    description = "Untrusted Java servlet or Spring input reaches command execution sink",
    language = Language::Java,
    fn check(_self, source, tree) {
        let spec = java_taint::java_taint_rule_specs()
            .into_iter()
            .find(|(id, _)| *id == _self.id())
            .map(|(_, spec)| spec)
            .unwrap_or_default();
        run_java_taint_single(_self.id(), source, tree, &spec)
    }
}

pub struct TaintArgumentInjection;

impl_rule! {
    TaintArgumentInjection,
    id = "java/taint-argument-injection",
    severity = Severity::Medium,
    cwe = Some("CWE-88"),
    description = "Untrusted Java servlet or Spring input reaches an argument of a fixed command-line program",
    language = Language::Java,
    fn check(_self, source, tree) {
        let spec = java_taint::java_taint_rule_specs()
            .into_iter()
            .find(|(id, _)| *id == _self.id())
            .map(|(_, spec)| spec)
            .unwrap_or_default();
        run_java_taint_single(_self.id(), source, tree, &spec)
    }
}

pub struct TaintPathTraversal;

impl_rule! {
    TaintPathTraversal,
    id = "java/taint-path-traversal",
    severity = Severity::High,
    cwe = Some("CWE-22"),
    description = "Untrusted Java servlet or Spring input is used to build a file path",
    language = Language::Java,
    fn check(_self, source, tree) {
        let spec = java_taint::java_taint_rule_specs()
            .into_iter()
            .find(|(id, _)| *id == _self.id())
            .map(|(_, spec)| spec)
            .unwrap_or_default();
        run_java_taint_single(_self.id(), source, tree, &spec)
    }
}

pub struct TaintLdapInjection;

impl_rule! {
    TaintLdapInjection,
    id = "java/taint-ldap-injection",
    severity = Severity::High,
    cwe = Some("CWE-90"),
    description = "Untrusted Java servlet or Spring input reaches an LDAP search filter",
    language = Language::Java,
    fn check(_self, source, tree) {
        let spec = java_taint::java_taint_rule_specs()
            .into_iter()
            .find(|(id, _)| *id == _self.id())
            .map(|(_, spec)| spec)
            .unwrap_or_default();
        run_java_taint_single(_self.id(), source, tree, &spec)
    }
}

pub struct TaintXpathInjection;

impl_rule! {
    TaintXpathInjection,
    id = "java/taint-xpath-injection",
    severity = Severity::High,
    cwe = Some("CWE-643"),
    description = "Untrusted Java servlet or Spring input reaches an XPath expression",
    language = Language::Java,
    fn check(_self, source, tree) {
        let spec = java_taint::java_taint_rule_specs()
            .into_iter()
            .find(|(id, _)| *id == _self.id())
            .map(|(_, spec)| spec)
            .unwrap_or_default();
        run_java_taint_single(_self.id(), source, tree, &spec)
    }
}

pub struct TaintSsrf;

impl_rule! {
    TaintSsrf,
    id = "java/taint-ssrf",
    severity = Severity::High,
    cwe = Some("CWE-918"),
    description = "Untrusted Java servlet or Spring input reaches outbound URL sink",
    language = Language::Java,
    fn check(_self, source, tree) {
        let spec = java_taint::java_taint_rule_specs()
            .into_iter()
            .find(|(id, _)| *id == _self.id())
            .map(|(_, spec)| spec)
            .unwrap_or_default();
        run_java_taint_single(_self.id(), source, tree, &spec)
    }
}

pub struct TaintUnsafeDeserialization;

impl_rule! {
    TaintUnsafeDeserialization,
    id = "java/taint-unsafe-deserialization",
    severity = Severity::Critical,
    cwe = Some("CWE-502"),
    description = "Untrusted Java servlet or Spring input reaches unsafe deserialization sink",
    language = Language::Java,
    fn check(_self, source, tree) {
        let spec = java_taint::java_taint_rule_specs()
            .into_iter()
            .find(|(id, _)| *id == _self.id())
            .map(|(_, spec)| spec)
            .unwrap_or_default();
        run_java_taint_single(_self.id(), source, tree, &spec)
    }
}

pub struct TaintTrustBoundary;

impl_rule! {
    TaintTrustBoundary,
    id = "java/taint-trust-boundary",
    severity = Severity::Medium,
    cwe = Some("CWE-501"),
    description = "Request-derived data is stored in the HTTP session without validation",
    language = Language::Java,
    fn check(_self, source, tree) {
        let spec = java_taint::java_taint_rule_specs()
            .into_iter()
            .find(|(id, _)| *id == _self.id())
            .map(|(_, spec)| spec)
            .unwrap_or_default();
        run_java_taint_single(_self.id(), source, tree, &spec)
    }
}

// --- expression-language, JNDI and log injection (issue #642) ---

pub struct TaintExpressionLanguageInjection;

impl_rule! {
    TaintExpressionLanguageInjection,
    id = "java/taint-expression-language-injection",
    severity = Severity::Critical,
    cwe = Some("CWE-917"),
    description = "Untrusted Java servlet or Spring input is evaluated as an expression (SpEL, OGNL, MVEL, EL)",
    language = Language::Java,
    fn check(_self, source, tree) {
        let spec = java_taint::java_taint_rule_specs()
            .into_iter()
            .find(|(id, _)| *id == _self.id())
            .map(|(_, spec)| spec)
            .unwrap_or_default();
        run_java_taint_single(_self.id(), source, tree, &spec)
    }
}

pub struct TaintJndiInjection;

impl_rule! {
    TaintJndiInjection,
    id = "java/taint-jndi-injection",
    severity = Severity::High,
    cwe = Some("CWE-74"),
    description = "Untrusted Java servlet or Spring input is used as a JNDI lookup name",
    language = Language::Java,
    fn check(_self, source, tree) {
        let spec = java_taint::java_taint_rule_specs()
            .into_iter()
            .find(|(id, _)| *id == _self.id())
            .map(|(_, spec)| spec)
            .unwrap_or_default();
        run_java_taint_single(_self.id(), source, tree, &spec)
    }
}

pub struct TaintLogInjection;

impl_rule! {
    TaintLogInjection,
    id = "java/taint-log-injection",
    severity = Severity::Medium,
    cwe = Some("CWE-117"),
    description = "Untrusted Java servlet or Spring input is logged without neutralising CR and LF",
    language = Language::Java,
    fn check(_self, source, tree) {
        let spec = java_taint::java_taint_rule_specs()
            .into_iter()
            .find(|(id, _)| *id == _self.id())
            .map(|(_, spec)| spec)
            .unwrap_or_default();
        run_java_taint_single(_self.id(), source, tree, &spec)
    }
}

// --- end expression-language, JNDI and log injection ---
// ─── XXE, reflected XSS and open redirect taint rules ─────────────────────

macro_rules! java_taint_rule {
    ($name:ident, $id:literal, $sev:expr, $cwe:literal, $desc:literal) => {
        pub struct $name;

        impl_rule! {
            $name,
            id = $id,
            severity = $sev,
            cwe = Some($cwe),
            description = $desc,
            language = Language::Java,
            fn check(_self, source, tree) {
                let spec = java_taint::java_taint_rule_specs()
                    .into_iter()
                    .find(|(id, _)| *id == _self.id())
                    .map(|(_, spec)| spec)
                    .unwrap_or_default();
                run_java_taint_single(_self.id(), source, tree, &spec)
            }
        }
    };
}

java_taint_rule!(
    TaintXxe,
    "java/taint-xxe",
    Severity::High,
    "CWE-611",
    "Untrusted XML reaches a Java parser whose factory has no XXE hardening"
);
java_taint_rule!(
    TaintXss,
    "java/taint-xss",
    Severity::High,
    "CWE-79",
    "Untrusted Java servlet or Spring input is written to the response without HTML encoding"
);
java_taint_rule!(
    TaintOpenRedirect,
    "java/taint-open-redirect",
    Severity::Medium,
    "CWE-601",
    "Untrusted Java servlet or Spring input decides a redirect target without an allow-list"
);

#[cfg(test)]
mod precision_tests {
    use super::*;
    use crate::engine::parser::parse_file;
    use crate::rules::{FileContext, Rule};

    fn run(rule: &dyn Rule, src: &str) -> Vec<Finding> {
        let tree = parse_file(src, Language::Java).expect("Java fixture should parse");
        rule.check_with_context(src, &tree, &FileContext::default())
    }

    #[test]
    fn constant_concatenation_sql_is_not_flagged() {
        let src = r#"class C { void f(java.sql.Statement s, String p) throws Exception {
            s.executeQuery("SELECT " + "a" + " FROM " + ("t" + "x"));
            s.execute("SELECT " + "1");
            s.executeQuery("SELECT * FROM t WHERE a=" + p);
        } }"#;
        let findings = run(&NoSqlInjection, src);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].line, 4);
    }

    #[test]
    fn sql_built_from_request_reads_is_left_to_taint() {
        // Request input folded into a local in the same method is the taint
        // rule's case (it sees constant replacement); a parameter is not.
        let src = r#"class C {
            void a(javax.servlet.http.HttpServletRequest request, java.sql.Statement s) throws Exception {
                String bar = request.getParameter("x");
                String sql = "SELECT * FROM t WHERE a = '" + bar + "'";
                s.executeQuery(sql);
            }
            void b(String name, java.sql.Statement s) throws Exception {
                String sql = "SELECT * FROM t WHERE a = '" + name + "'";
                s.executeQuery(sql);
            }
        }"#;
        let findings = run(&NoSqlInjection, src);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].line, 9);
    }

    #[test]
    fn non_jdbc_execute_is_not_flagged() {
        let src = r#"class C extends B { void f(java.util.concurrent.Executor executor, String p) {
            executor.execute("job-" + p);
            super.execute("x" + p);
        } }"#;
        assert!(run(&NoSqlInjection, src).is_empty());
    }

    #[test]
    fn encoded_or_constant_output_is_not_xss() {
        let src = r#"class C { void f(javax.servlet.http.HttpServletResponse response, String p) throws Exception {
            response.getWriter().println("a" + "b");
            response.getWriter().println("x: " + org.owasp.esapi.ESAPI.encoder().encodeForHTML(p));
            response.getWriter().write(Encode.forHtml(p) + ("<" + "b>"));
            response.getWriter().println("x: " + p);
            response.getWriter().println(p.trim());
        } }"#;
        let findings = run(&NoXss, src);
        let lines: Vec<usize> = findings.iter().map(|f| f.line).collect();
        assert_eq!(lines, vec![5, 6], "{findings:?}");
    }

    #[test]
    fn xss_flow_constant_condition_and_collections() {
        let src = r#"class C {
            void tp1(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse response) throws Exception {
                String param = req.getParameter("p");
                int num = 106;
                String bar = (7 * 42) - num > 200 ? "safe" : param;
                response.getWriter().println(bar);
            }
            void ok1(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse response) throws Exception {
                String param = req.getParameter("p");
                int num = 106;
                String bar = (7 * 18) + num > 200 ? "safe" : param;
                response.getWriter().println(bar);
            }
            void tp2(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse response) throws Exception {
                String param = req.getParameter("p");
                java.util.List<String> l = new java.util.ArrayList<String>();
                l.add("a"); l.add(param); l.remove(1);
                l.add(param);
                response.getWriter().println(l.get(1));
            }
            void ok2(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse response) throws Exception {
                String param = req.getParameter("p");
                java.util.List<String> l = new java.util.ArrayList<String>();
                l.add("a"); l.add(param); l.remove(1);
                response.getWriter().println(l.get(0));
            }
            void tp3(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse response) throws Exception {
                String param = req.getParameter("p");
                String bar = "x";
                switch ('B') { case 'A': bar = "a"; break; case 'B': bar = param; break; }
                response.getWriter().println(bar);
            }
            void ok3(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse response) throws Exception {
                String param = req.getParameter("p");
                String bar = param;
                switch ('B') { case 'A': bar = param; break; case 'B': bar = "b"; break; }
                response.getWriter().println(bar);
            }
            void tp4(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse response) throws Exception {
                String bar = req.getParameter("p");
                response.getWriter().println(bar);
            }
            void ok4(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse response) throws Exception {
                String bar = req.getParameter("p");
                bar = "fixed";
                response.getWriter().println(bar);
            }
        }"#;
        let lines: Vec<usize> = run(&NoXss, src).iter().map(|f| f.line).collect();
        assert_eq!(lines, vec![6, 19, 31, 41], "{lines:?}");
    }

    #[test]
    fn command_injection_flow_constant_condition() {
        let src = r#"class C {
            void tp(String param) throws Exception {
                int n = 106;
                String bar = (7 * 42) - n > 200 ? "x" : param;
                Runtime.getRuntime().exec("echo " + bar);
            }
            void ok(String param) throws Exception {
                int n = 86;
                String bar = (7 * 42) - n > 200 ? "x" : param;
                Runtime.getRuntime().exec("echo " + bar);
            }
        }"#;
        let lines: Vec<usize> = run(&NoCommandInjection, src)
            .iter()
            .map(|f| f.line)
            .collect();
        assert_eq!(lines, vec![5], "{lines:?}");
    }

    #[test]
    fn xss_format_sinks_need_unsanitised_value() {
        let src = r#"class C {
            void tp(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse response) throws Exception {
                String bar = req.getParameter("p");
                Object[] obj = {"a", bar};
                response.getWriter().format("Formatted like: %1$s and %2$s.", obj);
            }
            void tp_printf(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse response) throws Exception {
                response.getWriter().printf("hi %s", req.getParameter("p"));
            }
            void ok_replaced(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse response) throws Exception {
                String bar = req.getParameter("p");
                bar = "fixed";
                Object[] obj = {"a", bar};
                response.getWriter().format("Formatted like: %1$s and %2$s.", obj);
            }
            void ok_encoded(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse response) throws Exception {
                response.getWriter().printf("hi %s", Encode.forHtml(req.getParameter("p")));
            }
            void ok_literal(javax.servlet.http.HttpServletResponse response) throws Exception {
                response.getWriter().format("static %s", "x");
            }
        }"#;
        let lines: Vec<usize> = run(&NoXss, src).iter().map(|f| f.line).collect();
        assert_eq!(lines, vec![5, 8], "{lines:?}");
    }

    #[test]
    fn xss_numbers_class_names_and_own_cookies_cannot_carry_markup() {
        // Numbers, booleans and class names are not markup; a cookie the servlet builds from
        // such constants is not the request's cookie. Each unsafe twin below keeps a finding.
        let src = r#"class C {
            void ok_number(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse response) throws Exception {
                int n = Integer.parseInt(req.getParameter("p"));
                response.getWriter().println("n=" + n);
            }
            void ok_len(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse response) throws Exception {
                response.getWriter().println("len " + req.getParameter("p").length());
            }
            void ok_cookie(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse response) throws Exception {
                float r = new java.util.Random().nextFloat();
                Cookie c = new Cookie("n" + this.getClass().getName(), Float.toString(r));
                c.setPath(req.getRequestURI());
                response.getWriter().println(c.getName() + c.getValue());
            }
            void tp_cookie_from_request(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse response) throws Exception {
                Cookie c = new Cookie("n", req.getParameter("p"));
                response.getWriter().println(c.getValue());
            }
            void tp_cookie_set(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse response) throws Exception {
                Cookie c = new Cookie("n", "v");
                c.setValue(req.getParameter("p"));
                response.getWriter().println(c.getValue());
            }
            void tp_path(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse response) throws Exception {
                Cookie c = new Cookie("n", "v");
                c.setPath(req.getRequestURI());
                response.getWriter().println(c.getPath());
            }
            void tp_buffer(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse response) throws Exception {
                char[] buf = new char[64];
                int n = req.getReader().read(buf);
                response.getWriter().write(buf, 0, n);
            }
        }"#;
        let lines: Vec<usize> = run(&NoXss, src).iter().map(|f| f.line).collect();
        assert_eq!(lines, vec![17, 22, 27, 32], "{lines:?}");
    }

    #[test]
    fn property_key_strings_are_not_secrets() {
        let src = r#"class C {
            static final String A = "x";
            String passwordKey = "db.password";
            String secretEnv = "DB_PASSWORD_FILE";
            String tokenRef = "${app.secret.token}";
            String password = "hunter2-prod-Xk9";
            String apiKey = "sk_live_abcdef123456";
        }"#;
        let findings = run(&NoHardcodedSecret, src);
        let lines: Vec<usize> = findings.iter().map(|f| f.line).collect();
        assert_eq!(lines, vec![6, 7], "{findings:?}");
    }
}
