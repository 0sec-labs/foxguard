use std::sync::OnceLock;

use regex::Regex;

use crate::impl_rule;
use crate::rules::common::InputSource;
use crate::rules::common::{
    hardcoded_secret_re, is_secret_value_long_enough, make_finding, walk_tree,
};
use crate::rules::local_calls::LocalCalls;
use crate::rules::Rule;
use crate::{Language, Severity};

// ─── Path / identifier helpers ───────────────────────────────────────────────

/// Returns the final segment of a Rust call path.
///
/// For a `call_expression` function field, the text is a scoped or simple
/// identifier such as `std::mem::transmute`, `Path::new`, or `transmute`.
/// This strips any leading path qualifiers and any trailing turbofish/generic
/// arguments, yielding the bare callee name (`transmute`, `new`, ...).
/// Used to match callees by exact identifier rather than substring, which
/// avoids flagging user helpers like `my_transmute_wrapper`.
fn last_path_segment(func_text: &str) -> &str {
    let segment = match func_text.rsplit_once("::") {
        Some((_, last)) => last,
        None => func_text,
    };
    // Drop any turbofish / generic suffix (`transmute::<T>` would already be
    // split above, but a bare `foo::<T>` keeps the `<...>` here).
    match segment.find('<') {
        Some(idx) => segment[..idx].trim(),
        None => segment.trim(),
    }
}

/// Match a qualified or bare `Type::method` without allocating for each call.
fn last_two_path_segments(func_text: &str) -> &str {
    let trimmed = func_text.split('<').next().unwrap_or_default().trim();
    trimmed
        .rsplitn(3, "::")
        .nth(2)
        .map_or(trimmed, |prefix| &trimmed[prefix.len() + 2..])
}

// ─── Static regex helpers (compiled once) ────────────────────────────────────

fn rust_sql_methods_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(
        || match Regex::new(r"(?i)\b(query|sql_query|execute|raw_sql)\b") {
            Ok(re) => re,
            Err(error) => panic!("static Rust SQL method regex should compile: {error}"),
        },
    )
}

/// Returns true if a call argument node is a compile-time constant that cannot
/// carry attacker input: a string literal, or a reference to a constant
/// identifier (Rust constants are conventionally `SCREAMING_SNAKE_CASE`, e.g.
/// `Command::new(GIT_BINARY)` or `Command::new(config::GIT_BINARY)`). Dynamic
/// values (locals, function results, format! results) are not constant.
fn arg_is_constant(arg: tree_sitter::Node<'_>, src: &str) -> bool {
    match arg.kind() {
        "string_literal" | "raw_string_literal" => true,
        "identifier" | "scoped_identifier" => {
            let text = &src[arg.byte_range()];
            // Take the final path segment and check it is a SCREAMING_SNAKE_CASE
            // constant name (all uppercase letters, digits, or underscores, with
            // at least one letter).
            let name = last_path_segment(text);
            !name.is_empty()
                && name.chars().any(|c| c.is_ascii_alphabetic())
                && name
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        }
        "macro_invocation" => {
            let text = &src[arg.byte_range()];
            // These macros expand to compile-time string constants, so they do
            // not carry runtime attacker input into Command::new / Path::new.
            matches!(
                text.split_once('!').map(|(name, _)| name.trim()),
                Some("env" | "concat" | "stringify" | "include_str")
            )
        }
        _ => false,
    }
}

/// Returns true if a `format!(...)` macro body contains at least one real
/// interpolation placeholder (`{}`, `{0}`, `{name}`, ...). Escaped braces
/// (`{{` / `}}`) do not count. A `format!` with no placeholder produces a
/// constant string and cannot carry injected input, so it should not be
/// flagged as SQL injection.
fn format_has_interpolation(macro_text: &str) -> bool {
    let bytes = macro_text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            // `{{` is an escaped literal brace, not a placeholder.
            if bytes.get(i + 1) == Some(&b'{') {
                i += 2;
                continue;
            }
            return true;
        }
        i += 1;
    }
    false
}

/// Returns true if `token` appears as a leading word of any `::`-separated
/// segment of `path` (already lowercased). A "leading word" is the token at the
/// start of a segment, terminated by the end of the segment or a `_`/non-word
/// boundary — e.g. `rsa` matches the `rsa` crate or `rsa_pss`, and `ed25519`
/// matches the `ed25519_dalek` crate, but neither matches a buried occurrence
/// such as `user_ed25519_key_id` or `my_rsa_helper`.
fn crypto_token_in_path(path_lower: &str, token: &str) -> bool {
    path_lower.split("::").any(|segment| {
        let segment = segment.trim();
        match segment.strip_prefix(token) {
            // Exact segment match (e.g. `rsa`, `ecdsa`).
            Some("") => true,
            // Token is a prefix followed by a word separator (e.g.
            // `ed25519_dalek`, `rsa_pss`). The next char must not be a
            // continuation of the same word (alphanumeric), otherwise
            // `dsael` would match `dsa`. We only allow `_` as the separator
            // since these are crate/module identifiers.
            Some(rest) => rest.starts_with('_'),
            None => false,
        }
    })
}

/// If `func_text` (a call's function path) names a weak hash algorithm as one
/// of its complete `::`-separated path segments, returns the canonical
/// algorithm label ("MD5" / "SHA1"). Matching on whole segments avoids
/// substring false positives like `sha1sum_path` or `md5_is_fine_helper`.
fn weak_hash_algo_in_call(func_text: &str) -> Option<&'static str> {
    let path = match func_text.find('<') {
        Some(idx) => &func_text[..idx],
        None => func_text,
    };
    for segment in path.split("::") {
        match segment.trim() {
            "md5" | "Md5" | "MD5" => return Some("MD5"),
            "sha1" | "Sha1" | "SHA1" => return Some("SHA1"),
            _ => {}
        }
    }
    None
}

// ─── Rule 1: unsafe-block ─────────────────────────────────────────────────────

// A rationale documents a review obligation, not proof of memory safety.
fn has_safety_comment(mut node: tree_sitter::Node<'_>, src: &str) -> bool {
    let row = node.start_position().row;
    while let Some(parent) = node.parent() {
        if parent.start_position().row != row {
            break;
        }
        node = parent;
    }
    while let Some(comment) = node.prev_named_sibling() {
        if comment.kind() != "line_comment"
            || comment.end_position().row + 1 < node.start_position().row
            || !src[..comment.start_byte()]
                .rsplit('\n')
                .next()
                .unwrap_or_default()
                .trim()
                .is_empty()
        {
            break;
        }
        let text = src[comment.byte_range()].trim_start_matches('/').trim();
        if let Some(reason) = text.strip_prefix("SAFETY:") {
            return !reason.trim().is_empty();
        }
        node = comment;
    }
    false
}

pub struct UnsafeBlock;

impl_rule! {
    UnsafeBlock,
    id = "rs/unsafe-block",
    severity = Severity::Medium,
    cwe = Some("CWE-676"),
    description = "Use of unsafe block bypasses Rust memory safety guarantees",
    language = Language::Rust,
    fn check(_self, source, tree) {

        let mut findings = Vec::new();

        walk_tree(tree.root_node(), source, &mut |node, src| {
            if node.kind() == "unsafe_block" {
                let documented = has_safety_comment(node, src);
                let mut finding = make_finding(
                    _self.id(),
                    if documented { Severity::Low } else { _self.severity() },
                    _self.cwe(),
                    if documented {
                        "Documented unsafe block — verify that the SAFETY rationale still holds"
                    } else {
                        "unsafe block bypasses Rust memory safety — ensure correctness is manually verified"
                    },
                    node,
                    src,
                );
                if documented {
                    finding.tags.push("documented-unsafe".into());
                }
                findings.push(finding);
            }
        });
        findings

    }
}

// ─── Rule 2: transmute-usage ──────────────────────────────────────────────────

pub struct TransmuteUsage;

impl_rule! {
    TransmuteUsage,
    id = "rs/transmute-usage",
    severity = Severity::High,
    cwe = Some("CWE-843"),
    description = "Use of std::mem::transmute can cause type confusion and undefined behavior",
    language = Language::Rust,
    fn check(_self, source, tree) {

        let mut findings = Vec::new();

        walk_tree(tree.root_node(), source, &mut |node, src| {
            if node.kind() == "call_expression" {
                if let Some(func) = node.child_by_field_name("function") {
                    let func_text = &src[func.byte_range()];
                    // Match only when the final call-path segment is exactly
                    // `transmute` (e.g. `std::mem::transmute`, `mem::transmute`,
                    // or a bare `transmute`). A substring check would also flag
                    // user helpers like `my_transmute_wrapper(...)`.
                    if last_path_segment(func_text) == "transmute" {
                        findings.push(make_finding(
                            _self.id(),
                            _self.severity(),
                            _self.cwe(),
                            "std::mem::transmute can cause type confusion and undefined behavior — prefer safe casts",
                            node,
                            src,
                        ));
                    }
                }
            }
        });
        findings

    }
}

// ─── Rule 3: no-command-injection ─────────────────────────────────────────────

pub struct NoCommandInjection;

impl_rule! {
    NoCommandInjection,
    id = "rs/no-command-injection",
    severity = Severity::Critical,
    cwe = Some("CWE-78"),
    description = "Potential command injection via Command::new with dynamic input",
    language = Language::Rust,
    fn check(_self, source, tree) {

        let mut findings = Vec::new();

        walk_tree(tree.root_node(), source, &mut |node, src| {
            if node.kind() == "call_expression" {
                if let Some(func) = node.child_by_field_name("function") {
                    let func_text = &src[func.byte_range()];
                    // Only match the direct Command::new call, not chained methods
                    if func_text == "Command::new"
                        || func_text == "std::process::Command::new"
                        || func_text == "process::Command::new"
                    {
                        if let Some(args) = node.child_by_field_name("arguments") {
                            let mut is_constant = false;
                            if let Some(first_arg) = args.named_child(0) {
                                is_constant = arg_is_constant(first_arg, src);
                            }
                            if !is_constant {
                                findings.push(make_finding(
                                    _self.id(),
                                    _self.severity(),
                                    _self.cwe(),
                                    "Command::new called with dynamic argument — risk of command injection",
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

// ─── Rule 4: no-sql-injection ─────────────────────────────────────────────────

pub struct NoSqlInjection;

impl_rule! {
    NoSqlInjection,
    id = "rs/no-sql-injection",
    severity = Severity::Critical,
    cwe = Some("CWE-89"),
    description = "Potential SQL injection via format! macro in query argument",
    language = Language::Rust,
    fn check(_self, source, tree) {

        let mut findings = Vec::new();
        let sql_methods = rust_sql_methods_re();

        walk_tree(tree.root_node(), source, &mut |node, src| {
            if node.kind() == "call_expression" {
                if let Some(func) = node.child_by_field_name("function") {
                    let func_text = &src[func.byte_range()];
                    if sql_methods.is_match(func_text) {
                        if let Some(args) = node.child_by_field_name("arguments") {
                            // Check if any argument is a format! macro invocation
                            let mut arg_cursor = args.walk();
                            for arg in args.children(&mut arg_cursor) {
                                if arg.kind() == "macro_invocation" {
                                    let macro_text = &src[arg.byte_range()];
                                    // Only flag a `format!` that actually
                                    // interpolates a value. A static
                                    // `format!("SELECT 1")` with no `{}`
                                    // placeholder cannot inject anything and was
                                    // a false positive.
                                    if macro_text.starts_with("format!")
                                        && format_has_interpolation(macro_text)
                                    {
                                        findings.push(make_finding(
                                            _self.id(),
                                            _self.severity(),
                                            _self.cwe(),
                                            "SQL query built with format! macro — use parameterized queries",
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
        });
        findings

    }
}

// ─── Rule 5: no-weak-hash ────────────────────────────────────────────────────

pub struct NoWeakHash;

impl_rule! {
    NoWeakHash,
    id = "rs/no-weak-hash",
    severity = Severity::Medium,
    cwe = Some("CWE-328"),
    description = "Use of weak cryptographic hash (MD5/SHA1)",
    language = Language::Rust,
    fn check(_self, source, tree) {

        let mut findings = Vec::new();

        walk_tree(tree.root_node(), source, &mut |node, src| {
            // Detect function calls at the use site: Md5::new(), Sha1::new(),
            // md5::compute(), etc. We deliberately do NOT flag `use md5;`
            // imports — a dead/unused import is not itself a vulnerability and
            // produced false positives. The algorithm name must appear as a
            // complete `::`-separated path segment so identifiers that merely
            // contain it (e.g. a `sha1sum_path` helper) are not matched.
            if node.kind() == "call_expression" {
                if let Some(func) = node.child_by_field_name("function") {
                    let func_text = &src[func.byte_range()];
                    if let Some(algo) = weak_hash_algo_in_call(func_text) {
                        findings.push(make_finding(
                            _self.id(),
                            _self.severity(),
                            _self.cwe(),
                            &format!(
                                "{} is cryptographically weak — use SHA-256 or stronger",
                                algo
                            ),
                            node,
                            src,
                        ));
                    }
                }
            }
        });
        findings

    }
}

// ─── Rule: pq-vulnerable-crypto ───────────────────────────────────────────

pub struct PqVulnerableCrypto;

impl_rule! {
    PqVulnerableCrypto,
    id = "rs/pq-vulnerable-crypto",
    severity = Severity::Low,
    cwe = Some("CWE-327"),
    description = "Use of quantum-vulnerable cryptographic algorithm (RSA/ECDSA/ECDH/Ed25519/X25519)",
    language = Language::Rust,
    // CNSA 2.0 class: web/cloud (exclusive-use 2033).
    cnsa2_deadline = "2033",
    fn check(_self, source, tree) {

        let mut findings = Vec::new();

        walk_tree(tree.root_node(), source, &mut |node, src| {
            if node.kind() == "call_expression" {
                if let Some(func) = node.child_by_field_name("function") {
                    // Only match direct calls (scoped_identifier like rsa::Foo::new),
                    // not chained method calls (field_expression like .unwrap())
                    if func.kind() != "scoped_identifier" && func.kind() != "identifier" {
                        return;
                    }
                    let func_text = &src[func.byte_range()];
                    let func_lower = func_text.to_lowercase();
                    // Skip PQ-safe algorithms. fn_dsa (FIPS 206, draft) and hqc
                    // (5th NIST selection, code-based KEM, draft std 2026) are
                    // recognised here so early adopters of those crates aren't flagged.
                    if func_lower.contains("ml_dsa")
                        || func_lower.contains("ml_kem")
                        || func_lower.contains("slh_dsa")
                        || func_lower.contains("fn_dsa")
                        || func_lower.contains("hqc")
                    {
                        return;
                    }
                    // Match the algorithm as a complete leading word of a path
                    // segment (crate/module identifier), not an arbitrary
                    // substring. This keeps `rsa::RsaPrivateKey::new` and
                    // `ed25519_dalek::SigningKey::generate` flagged while
                    // ignoring incidental matches like a `user_ed25519_key_id`
                    // identifier passed through a call path.
                    let has = |token: &str| crypto_token_in_path(&func_lower, token);
                    let (algo, canonical_algo, replacement) = if has("ed25519") {
                        ("Ed25519", "Ed25519", "General use (FIPS category III): ML-DSA-65 (FIPS 204) or FN-DSA (FIPS 206, draft) for smaller signatures, with hybrid certificate chains during transition. CNSA 2.0 / NSS: ML-DSA-87 for signatures.")
                    } else if has("x25519") {
                        ("X25519", "X25519", "General use (FIPS category III): X25519MLKEM768 hybrid KEM (FIPS 203), or HQC (code-based diversity hedge, draft) as a non-lattice alternative. CNSA 2.0 / NSS: ML-KEM-1024 for key establishment.")
                    } else if has("rsa") {
                        ("RSA", "RSA", "General use (FIPS category III): X25519MLKEM768 hybrid KEM (or HQC for code-based diversity) for encryption, ML-DSA-65 (FIPS 204) / FN-DSA (FIPS 206, draft) with hybrid cert chains for signatures. CNSA 2.0 / NSS: ML-KEM-1024 for key establishment, ML-DSA-87 for signatures.")
                    } else if has("ecdsa") {
                        ("ECDSA", "ECDSA", "General use (FIPS category III): ML-DSA-65 (FIPS 204) or FN-DSA (FIPS 206, draft) for smaller signatures, with hybrid certificate chains during transition. CNSA 2.0 / NSS: ML-DSA-87 for signatures.")
                    } else if has("p256") || has("p384") || has("p521") || has("k256") {
                        ("ECDH/ECDSA (elliptic curve)", "ECDSA", "General use (FIPS category III): X25519MLKEM768 hybrid KEM (or HQC for code-based diversity) or ML-DSA-65 (FIPS 204) / FN-DSA (FIPS 206, draft) with hybrid cert chains. CNSA 2.0 / NSS: ML-KEM-1024 for key establishment, ML-DSA-87 for signatures.")
                    } else if has("dsa") {
                        ("DSA", "DSA", "General use (FIPS category III): ML-DSA-65 (FIPS 204) or FN-DSA (FIPS 206, draft) for smaller signatures, with hybrid certificate chains during transition. CNSA 2.0 / NSS: ML-DSA-87 for signatures.")
                    } else {
                        return;
                    };
                    let mut f = make_finding(
                        _self.id(),
                        _self.severity(),
                        _self.cwe(),
                        &format!(
                            "{} is quantum-vulnerable — migrate to {}",
                            algo, replacement
                        ),
                        node,
                        src,
                    );
                    f.tags = vec!["PQ".into()];
                    f.crypto_algorithm = Some(canonical_algo.to_string());
                    findings.push(f);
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
    id = "rs/pq-ready-crypto",
    severity = Severity::Low,
    cwe = None,
    description = "Post-quantum / hybrid cryptographic algorithm in use (ML-KEM, ML-DSA, SLH-DSA, FN-DSA, HQC, or hybrid KEM)",
    language = Language::Rust,
    fn check(_self, source, _tree) {
        crate::rules::pq::pq_ready_findings(_self.id(), source, _self.language())
    }
}

// ─── Rule 6: no-hardcoded-secret ──────────────────────────────────────────────

pub struct NoHardcodedSecret;

impl_rule! {
    NoHardcodedSecret,
    id = "rs/no-hardcoded-secret",
    severity = Severity::High,
    cwe = Some("CWE-798"),
    description = "Hardcoded secret or credential detected",
    language = Language::Rust,
    fn check_with_context(_self, source, tree, ctx) {

        let mut findings = Vec::new();
        let secret_pattern = hardcoded_secret_re();

        walk_tree(tree.root_node(), source, &mut |node, src| {
            // let password = "hardcoded";
            if node.kind() == "let_declaration" {
                if let Some(pattern) = node.child_by_field_name("pattern") {
                    let name = &src[pattern.byte_range()];
                    if secret_pattern.is_match(name) {
                        if let Some(value) = node.child_by_field_name("value") {
                            if value.kind() == "string_literal" {
                                let val = &src[value.byte_range()];
                                let inner = val.trim_matches('"');
                                if is_secret_value_long_enough(inner, ctx.secret_thresholds) {
                                    findings.push(make_finding(
                                        _self.id(),
                                        _self.severity(),
                                        _self.cwe(),
                                        &format!(
                                            "Hardcoded secret in '{}' — use environment variables",
                                            name.trim()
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

// ─── Rule 7: tls-verify-disabled ──────────────────────────────────────────────

pub struct TlsVerifyDisabled;

impl_rule! {
    TlsVerifyDisabled,
    id = "rs/tls-verify-disabled",
    severity = Severity::High,
    cwe = Some("CWE-295"),
    description = "TLS certificate verification disabled with danger_accept_invalid_certs",
    language = Language::Rust,
    fn check(_self, source, tree) {

        let mut findings = Vec::new();

        walk_tree(tree.root_node(), source, &mut |node, src| {
            if node.kind() == "call_expression" {
                if let Some(func) = node.child_by_field_name("function") {
                    let func_text = &src[func.byte_range()];
                    if func_text.contains("danger_accept_invalid_certs") {
                        if let Some(args) = node.child_by_field_name("arguments") {
                            if let Some(first_arg) = args.named_child(0) {
                                let arg_text = &src[first_arg.byte_range()];
                                if arg_text == "true" {
                                    findings.push(make_finding(
                                        _self.id(),
                                        _self.severity(),
                                        _self.cwe(),
                                        "danger_accept_invalid_certs(true) disables TLS verification — prefer proper CA validation",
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

// ─── Rule 8: no-ssrf ─────────────────────────────────────────────────────────

pub struct NoSsrf;

impl_rule! {
    NoSsrf,
    id = "rs/no-ssrf",
    severity = Severity::High,
    cwe = Some("CWE-918"),
    description = "Potential SSRF via reqwest with dynamic URL",
    language = Language::Rust,
    fn check(_self, source, tree) {

        let mut findings = Vec::new();
        let mut calls = None;

        walk_tree(tree.root_node(), source, &mut |node, src| {
            if node.kind() == "call_expression" {
                if let Some(func) = node.child_by_field_name("function") {
                    let func_text = &src[func.byte_range()];
                    // Require the call to be reqwest-specific:
                    //   - the free function `reqwest::get(url)`, or
                    //   - a `.get(...)`/`.post(...)` method invoked on a
                    //     `reqwest`-prefixed receiver (e.g. `reqwest::Client::new().get(url)`
                    //     or `reqwest_client.get(url)`).
                    // The previous `src.contains("reqwest")` fallback flagged any
                    // `.get()`/`.post()` in a file that merely mentioned reqwest
                    // (e.g. in a comment), producing false positives.
                    let is_reqwest_get = func_text == "reqwest::get";
                    let is_reqwest_method = (func_text.ends_with(".get")
                        || func_text.ends_with(".post"))
                        && func_text.contains("reqwest");
                    if is_reqwest_get || is_reqwest_method {
                        if let Some(args) = node.child_by_field_name("arguments") {
                            if let Some(first_arg) = args.named_child(0) {
                                if first_arg.kind() != "string_literal" {
                                    let mut finding = make_finding(
                                        _self.id(),
                                        _self.severity(),
                                        _self.cwe(),
                                        &format!(
                                            "{} called with dynamic URL — validate and allowlist target hosts to prevent SSRF",
                                            func_text
                                        ),
                                        node,
                                        src,
                                    );
                                    let origin = if calls.get_or_insert_with(|| LocalCalls::new(tree.root_node(), source))
                                        .fixed(first_arg, |n| immutable_local(n, src)) {
                                        finding.tags.push("fixed-helper".into());
                                        InputSource::Internal
                                    } else { rust_input(first_arg, src, 0) };
                                    origin.annotate(&mut finding);
                                    findings.push(finding);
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

// ─── Rule 9: no-path-traversal ────────────────────────────────────────────────

// Find a local in the nearest enclosing block. Never cross a closure, a
// pattern that could rebind the name, or a nested item boundary.
fn local_binding<'a>(
    mut node: tree_sitter::Node<'a>,
    name: &str,
    src: &str,
) -> Option<tree_sitter::Node<'a>> {
    while let Some(parent) = node.parent() {
        match parent.kind() {
            "block" => {
                let mut prev = node.prev_named_sibling();
                while let Some(binding) = prev {
                    prev = binding.prev_named_sibling();
                    if binding.kind() != "let_declaration" {
                        continue;
                    }
                    let pattern = binding.child_by_field_name("pattern")?;
                    let text = &src[pattern.byte_range()];
                    if pattern.kind() == "identifier" {
                        if text == name {
                            return Some(binding);
                        }
                    } else if text.contains(name) {
                        return None;
                    }
                }
            }
            "for_expression" | "match_arm" => {
                let pattern = parent.child_by_field_name("pattern")?;
                if src[pattern.byte_range()].contains(name) {
                    return None;
                }
            }
            "if_expression" | "while_expression" => {
                let condition = parent.child_by_field_name("condition")?;
                if matches!(condition.kind(), "let_condition" | "let_chain") {
                    return None;
                }
            }
            "function_item" | "closure_expression" | "const_item" | "static_item" | "mod_item" => {
                return None
            }
            _ => {}
        }
        node = parent;
    }
    None
}

fn constant_path(mut arg: tree_sitter::Node<'_>, src: &str) -> bool {
    if arg.kind() == "reference_expression" {
        let Some(value) = arg.child_by_field_name("value") else {
            return false;
        };
        arg = value;
    }
    if arg_is_constant(arg, src) {
        return true;
    }
    if arg.kind() != "identifier" {
        return false;
    }
    immutable_local(arg, src)
        .is_some_and(|v| matches!(v.kind(), "string_literal" | "raw_string_literal"))
}

fn immutable_local<'t>(arg: tree_sitter::Node<'t>, src: &str) -> Option<tree_sitter::Node<'t>> {
    let binding = local_binding(arg, &src[arg.byte_range()], src)?;
    // `let mut` can have been reassigned since the initializer.
    let mut cursor = binding.walk();
    if binding
        .named_children(&mut cursor)
        .any(|c| c.kind() == "mutable_specifier")
    {
        return None;
    }
    binding.child_by_field_name("value")
}

// Wrapping a path for storage or returning it to a caller is not itself
// an access. Keep the boundary visible since the eventual use is unknown.
fn path_is_data(mut node: tree_sitter::Node<'_>, src: &str) -> bool {
    let Some(mut parent) = node.parent() else {
        return false;
    };
    if parent.kind() == "arguments" {
        let Some(call) = parent.parent() else {
            return false;
        };
        if !call
            .child_by_field_name("function")
            .is_some_and(|f| matches!(&src[f.byte_range()], "Some" | "Ok"))
        {
            return false;
        }
        node = call;
        let Some(outer) = call.parent() else {
            return false;
        };
        parent = outer;
    }
    match parent.kind() {
        "field_initializer" => parent.child_by_field_name("value") == Some(node),
        "return_expression" => true,
        "block" => {
            node.next_named_sibling().is_none()
                && parent.parent().is_some_and(|p| p.kind() == "function_item")
        }
        _ => false,
    }
}

fn rust_input(node: tree_sitter::Node<'_>, src: &str, depth: usize) -> InputSource {
    use InputSource::*;
    if depth >= 10 || node.has_error() {
        return Unknown;
    }
    let classify = |n| rust_input(n, src, depth + 1);
    match node.kind() {
        "string_literal" | "raw_string_literal" => Internal,
        "identifier" => immutable_local(node, src).map_or(Unknown, classify),
        "reference_expression" => node.child_by_field_name("value").map_or(Unknown, classify),
        "try_expression" | "parenthesized_expression" => {
            node.named_child(0).map_or(Unknown, classify)
        }
        "field_expression" => {
            let Some(value) = node.child_by_field_name("value") else {
                return Unknown;
            };
            if matches!(&src[value.byte_range()], "request" | "req" | "self.request") {
                return Request;
            }
            if option_field(node, src) {
                return Cli;
            }
            classify(value).max(Unknown)
        }
        "call_expression" => {
            let (Some(func), Some(args)) = (
                node.child_by_field_name("function"),
                node.child_by_field_name("arguments"),
            ) else {
                return Unknown;
            };
            match &src[func.byte_range()] {
                "std::env::args" | "std::env::args_os" | "env::args" | "env::args_os" => Cli,
                "std::env::var" | "std::env::var_os" | "env::var" | "env::var_os"
                    if args
                        .named_child(0)
                        .is_some_and(|n| n.kind() == "string_literal") =>
                {
                    Environment
                }
                "std::io::stdin" | "io::stdin" => External,
                _ if func.kind() == "field_expression" => {
                    let Some(value) = func.child_by_field_name("value") else {
                        return Unknown;
                    };
                    let origin = classify(value);
                    if func.child_by_field_name("field").is_some_and(|method| {
                        matches!(
                            &src[method.byte_range()],
                            "unwrap"
                                | "expect"
                                | "as_str"
                                | "as_ref"
                                | "to_string"
                                | "to_owned"
                                | "nth"
                                | "next"
                        )
                    }) {
                        origin
                    } else {
                        origin.max(Unknown)
                    }
                }
                _ => Unknown,
            }
        }
        _ => Unknown,
    }
}

// An options field converted for another helper isn't evidence of traversal.
// Require a typed options parameter, not just a variable named `args`. Keep
// filesystem calls and methods on the resulting path visible.
fn forwards_option_path(node: tree_sitter::Node<'_>, src: &str) -> bool {
    let Some(args) = node.parent().filter(|p| p.kind() == "arguments") else {
        return false;
    };
    let Some(callee) = args
        .parent()
        .and_then(|call| call.child_by_field_name("function"))
    else {
        return false;
    };
    let function = &src[callee.byte_range()];
    if function.contains("fs::")
        || function.contains("File::")
        || function.contains('.')
        || last_path_segment(function).split('_').any(|part| {
            matches!(
                part,
                "open"
                    | "read"
                    | "write"
                    | "create"
                    | "delete"
                    | "remove"
                    | "rename"
                    | "copy"
                    | "canonicalize"
                    | "metadata"
                    | "symlink"
                    | "link"
                    | "permissions"
                    | "truncate"
            )
        })
    {
        return false;
    }
    true
}

fn option_field(node: tree_sitter::Node<'_>, src: &str) -> bool {
    let mut field = node;
    while field.kind() == "field_expression" {
        let Some(value) = field.child_by_field_name("value") else {
            return false;
        };
        field = value;
    }
    if field.kind() != "identifier" {
        return false;
    }
    let name = &src[field.byte_range()];
    let mut current = node;
    while let Some(parent) = current.parent() {
        match parent.kind() {
            "function_item" => {
                let Some(params) = parent.child_by_field_name("parameters") else {
                    return false;
                };
                let mut cursor = params.walk();
                return params.named_children(&mut cursor).any(|param| {
                    param
                        .child_by_field_name("pattern")
                        .is_some_and(|p| &src[p.byte_range()] == name)
                        && param.child_by_field_name("type").is_some_and(|ty| {
                            let ty = &src[ty.byte_range()];
                            ["Args", "Options", "Opts", "Cli"]
                                .iter()
                                .any(|suffix| ty.ends_with(suffix))
                        })
                });
            }
            "closure_expression" => return false,
            "match_arm" | "for_expression" => {
                if parent.child_by_field_name("pattern").is_none_or(|p| {
                    src[p.byte_range()]
                        .split(|c: char| !c.is_alphanumeric() && c != '_')
                        .any(|s| s == name)
                }) {
                    return false;
                }
            }
            "if_expression" | "while_expression" => {
                if parent
                    .child_by_field_name("condition")
                    .is_none_or(|n| matches!(n.kind(), "let_condition" | "let_chain"))
                {
                    return false;
                }
            }
            "block" => {
                let mut prev = current.prev_named_sibling();
                while let Some(stmt) = prev {
                    if stmt.kind() == "let_declaration"
                        && stmt
                            .child_by_field_name("pattern")
                            .is_some_and(|p| src[p.byte_range()].contains(name))
                    {
                        return false;
                    }
                    prev = stmt.prev_named_sibling();
                }
            }
            _ => {}
        }
        current = parent;
    }
    false
}

// Inspecting a path's syntax is not a filesystem access. Do not exempt
// operations like join, canonicalize or exists, or paths passed to other calls.
fn is_lexical_path_use(node: tree_sitter::Node<'_>, src: &str) -> bool {
    let Some(field) = node.parent().filter(|p| p.kind() == "field_expression") else {
        return false;
    };
    field.child_by_field_name("value") == Some(node)
        && field.child_by_field_name("field").is_some_and(|name| {
            matches!(
                &src[name.byte_range()],
                "file_name"
                    | "file_stem"
                    | "extension"
                    | "is_absolute"
                    | "is_relative"
                    | "has_root"
                    | "display"
                    | "starts_with"
                    | "ends_with"
            )
        })
}

pub struct NoPathTraversal;

impl_rule! {
    NoPathTraversal,
    id = "rs/no-path-traversal",
    severity = Severity::Medium,
    cwe = Some("CWE-22"),
    description = "Potential path traversal via Path::new or PathBuf::from with dynamic input",
    language = Language::Rust,
    fn check(_self, source, tree) {

        let mut findings = Vec::new();
        let mut calls = None;

        walk_tree(tree.root_node(), source, &mut |node, src| {
            if node.kind() == "call_expression" {
                if let Some(func) = node.child_by_field_name("function") {
                    let func_text = &src[func.byte_range()];
                    // Match the constructor call exactly on its `Type::method`
                    // tail (`Path::new`, `PathBuf::from`) rather than via
                    // substring, so helpers like `validate_path_new(...)` are
                    // not flagged.
                    let tail = last_two_path_segments(func_text);
                    if tail == "Path::new" || tail == "PathBuf::from" {
                        if let Some(args) = node.child_by_field_name("arguments") {
                            if let Some(first_arg) = args.named_child(0) {
                                if is_lexical_path_use(node, src) || constant_path(first_arg, src) {
                                    return;
                                }
                                let stored = path_is_data(node, src);
                                let mut origin = rust_input(first_arg, src, 0);
                                let forwarded = !stored && origin == InputSource::Cli && forwards_option_path(node, src);
                                let message;
                                let mut finding = make_finding(
                                    _self.id(),
                                    if stored { Severity::Low } else { _self.severity() },
                                    _self.cwe(),
                                    if stored {
                                        "Dynamic path stored or returned — check containment before filesystem access"
                                    } else if forwarded {
                                        "Options path forwarded to a helper — review containment at the filesystem boundary"
                                    } else {
                                        message = format!(
                                            "{} called with dynamic path — validate input to prevent path traversal",
                                            func_text
                                        );
                                        &message
                                    },
                                    node,
                                    src,
                                );
                                if stored {
                                    finding.tags.push("path-construction".into());
                                } else if forwarded {
                                    finding.tags.push("options-path".into());
                                } else if calls.get_or_insert_with(|| LocalCalls::new(tree.root_node(), source))
                                    .fixed(first_arg, |n| immutable_local(n, src)) {
                                    finding.tags.push("fixed-helper".into());
                                    origin = InputSource::Internal;
                                }
                                origin.annotate(&mut finding);
                                findings.push(finding);
                            }
                        }
                    }
                }
            }
        });
        findings

    }
}

// ─── Rule 10: no-unwrap-in-lib ────────────────────────────────────────────────

pub struct NoUnwrapInLib;

/// Returns true if `path` looks like Rust *library* code, where a panic from
/// `.unwrap()`/`.expect()` would abort a caller's process. Binary entry points
/// (`main.rs`, files under a `bin/`/`examples/`/`benches/` directory) and test
/// files (under a `tests/` integration-test directory, or named `*_test.rs` /
/// `*_tests.rs` / `test_*.rs`) are excluded — panicking there is conventional
/// and not a library-correctness problem.
///
/// Note: the project's own fixtures live under `tests/fixtures/`, so we only
/// treat a `tests/` component as an integration-test root when it is *not*
/// followed by a `fixtures` component. This keeps `tests/fixtures/*.rs` (the
/// scanned sample files) classified as library code.
fn is_rust_lib_path(path: &std::path::Path) -> bool {
    let file_name = path
        .file_name()
        .and_then(|f| f.to_str())
        .unwrap_or_default();

    // Binary / generated entry points.
    if matches!(file_name, "main.rs" | "build.rs") {
        return false;
    }
    // Test file naming conventions.
    let stem = file_name.strip_suffix(".rs").unwrap_or(file_name);
    if stem == "tests"
        || stem.ends_with("_test")
        || stem.ends_with("_tests")
        || stem.starts_with("test_")
    {
        return false;
    }

    // Directory-based binary/test/example roots.
    let components: Vec<&str> = path
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .collect();
    for (i, comp) in components.iter().enumerate() {
        match *comp {
            "bin" | "examples" | "benches" => return false,
            "tests" => {
                // Real integration-test root, but not our own
                // `tests/fixtures/` sample tree.
                let next = components.get(i + 1).copied();
                if next != Some("fixtures") {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

/// Returns true if `node` is lexically inside a `#[test]`-annotated function or
/// a `#[cfg(test)]`-annotated module/item. Unwraps in test code are acceptable.
fn is_inside_test_item(node: tree_sitter::Node<'_>, src: &str) -> bool {
    let mut current = node.parent();
    while let Some(parent) = current {
        if matches!(parent.kind(), "function_item" | "mod_item") {
            // Inspect attribute siblings immediately preceding this item.
            let mut sibling = parent.prev_sibling();
            while let Some(attr) = sibling {
                match attr.kind() {
                    "attribute_item" => {
                        let text = &src[attr.byte_range()];
                        if text.contains("test") {
                            return true;
                        }
                    }
                    "line_comment" | "block_comment" => {}
                    _ => break,
                }
                sibling = attr.prev_sibling();
            }
        }
        current = parent.parent();
    }
    false
}

// fmt::Write for String never returns an I/O error. Only prove a direct
// write!(buf, ...).unwrap() with a visible local String. A writer
// parameter, a field, or a shadowing binding may be fallible.
fn writes_to_local_string(method: tree_sitter::Node<'_>, src: &str) -> bool {
    let Some(receiver) = method.child_by_field_name("value") else {
        return false;
    };
    if receiver.kind() != "macro_invocation"
        || !receiver
            .child_by_field_name("macro")
            .is_some_and(|name| matches!(&src[name.byte_range()], "write" | "writeln"))
    {
        return false;
    }
    let Some(tokens) = receiver.named_child(1) else {
        return false;
    };
    if tokens.kind() != "token_tree" || tokens.has_error() {
        return false;
    }
    let Some(args) = src.get(tokens.start_byte() + 1..tokens.end_byte().saturating_sub(1)) else {
        return false;
    };
    let dst = args.split(',').next().unwrap_or_default().trim();
    let dst = dst.strip_prefix("&mut ").unwrap_or(dst).trim();
    local_binding(method, dst, src)
        .and_then(|binding| binding.child_by_field_name("value"))
        .and_then(|v| v.child_by_field_name("function"))
        .is_some_and(|f| {
            matches!(
                last_two_path_segments(&src[f.byte_range()]),
                "String::new" | "String::with_capacity" | "String::from"
            )
        })
}

// Validate rather than assuming a hardcoded regex is well formed. Bound
// work on untrusted source, and don't guess at Rust escape decoding.
fn valid_literal_regex(method: tree_sitter::Node<'_>, src: &str) -> bool {
    let Some(call) = method.child_by_field_name("value") else {
        return false;
    };
    if call.kind() != "call_expression"
        || !call
            .child_by_field_name("function")
            .is_some_and(|f| matches!(&src[f.byte_range()], "Regex::new" | "regex::Regex::new"))
    {
        return false;
    }
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let Some(arg) = args.named_child(0) else {
        return false;
    };
    if args.named_child_count() != 1 || args.has_error() || arg.byte_range().len() > 4096 {
        return false;
    }
    let text = &src[arg.byte_range()];
    let pattern = match arg.kind() {
        "raw_string_literal" if text.starts_with('r') => {
            let Some((_, rest)) = text.split_once('"') else {
                return false;
            };
            let Some((body, _)) = rest.rsplit_once('"') else {
                return false;
            };
            body
        }
        "string_literal" if text.starts_with('"') && !text.contains('\\') => {
            &text[1..text.len() - 1]
        }
        _ => return false,
    };
    regex::RegexBuilder::new(pattern)
        .size_limit(256 * 1024)
        .build()
        .is_ok()
}

impl Rule for NoUnwrapInLib {
    fn id(&self) -> &str {
        "rs/no-unwrap-in-lib"
    }
    fn severity(&self) -> Severity {
        Severity::Medium
    }
    fn cwe(&self) -> Option<&str> {
        Some("CWE-248")
    }
    fn description(&self) -> &str {
        "Use of .unwrap() or .expect() can cause panics in production"
    }
    fn language(&self) -> Language {
        Language::Rust
    }
    fn applies_to_path(&self, path: &std::path::Path) -> bool {
        is_rust_lib_path(path)
    }
    fn check(&self, source: &str, tree: &tree_sitter::Tree) -> Vec<crate::Finding> {
        let mut findings = Vec::new();

        walk_tree(tree.root_node(), source, &mut |node, src| {
            if node.kind() == "call_expression" {
                if let Some(func) = node.child_by_field_name("function") {
                    let func_text = &src[func.byte_range()];
                    if func_text.ends_with(".unwrap") || func_text.ends_with(".expect") {
                        if is_inside_test_item(node, src)
                            || writes_to_local_string(func, src)
                            || valid_literal_regex(func, src)
                        {
                            return;
                        }
                        let method = if func_text.ends_with(".unwrap") {
                            ".unwrap()"
                        } else {
                            ".expect()"
                        };
                        findings.push(make_finding(
                            self.id(),
                            self.severity(),
                            self.cwe(),
                            &format!(
                                "{} can panic at runtime — use proper error handling with ? or match",
                                method
                            ),
                            node,
                            src,
                        ));
                    }
                }
            }
        });
        findings
    }
}
