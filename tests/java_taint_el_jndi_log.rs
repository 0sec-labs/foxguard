//! Fixture-driven tests for the Java expression-language, JNDI and log
//! injection taint rules (issue #642). Each family has a vulnerable fixture
//! counted exactly, a safe fixture that must stay silent for that rule, and an
//! unsafe-twin fixture: code that carries a look-alike mitigation which does not
//! dominate the sink, so every sink in it must still be reported.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

const EL: &str = "java/taint-expression-language-injection";
const JNDI: &str = "java/taint-jndi-injection";
const LOG: &str = "java/taint-log-injection";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

/// Rule id -> sorted finding lines for one fixture.
fn scan(name: &str) -> BTreeMap<String, Vec<u64>> {
    let output = Command::new(env!("CARGO_BIN_EXE_foxguard"))
        .args(["--config", "/dev/null", "-f", "json"])
        .arg(fixture(name))
        .output()
        .expect("failed to execute foxguard");
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("scan output should be JSON");
    let mut by_rule: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for f in report["findings"].as_array().expect("findings array") {
        by_rule
            .entry(f["rule_id"].as_str().unwrap_or_default().to_string())
            .or_default()
            .push(f["line"].as_u64().unwrap_or(0));
    }
    for lines in by_rule.values_mut() {
        lines.sort_unstable();
    }
    by_rule
}

fn lines(findings: &BTreeMap<String, Vec<u64>>, rule: &str) -> Vec<u64> {
    findings.get(rule).cloned().unwrap_or_default()
}

#[test]
fn expression_language_flags_every_evaluator() {
    let f = scan("java_taint_spel_vulnerable.java");
    // SpEL x3 (default context, StandardEvaluationContext, concatenated),
    // OGNL, MVEL, javax.el.
    assert_eq!(lines(&f, EL), vec![14, 20, 28, 34, 39, 46], "{f:?}");
}

#[test]
fn expression_language_ignores_constants_and_dominating_simple_context() {
    let f = scan("java_taint_spel_safe.java");
    assert_eq!(lines(&f, EL), Vec::<u64>::new(), "{f:?}");
}

#[test]
fn expression_language_simple_context_that_does_not_dominate_is_still_flagged() {
    let f = scan("java_taint_spel_unsafe_twin.java");
    // One finding per method.
    assert_eq!(lines(&f, EL), vec![16, 26, 35, 41, 49, 57], "{f:?}");
}

#[test]
fn jndi_flags_every_lookup_of_a_request_name() {
    let f = scan("java_taint_jndi_vulnerable.java");
    assert_eq!(lines(&f, JNDI), vec![12, 17, 21, 25, 31, 36], "{f:?}");
}

#[test]
fn jndi_ignores_constant_names_and_dominating_checks() {
    let f = scan("java_taint_jndi_safe.java");
    assert_eq!(lines(&f, JNDI), Vec::<u64>::new(), "{f:?}");
}

#[test]
fn jndi_checks_that_do_not_dominate_or_pin_the_name_are_still_flagged() {
    let f = scan("java_taint_jndi_unsafe_twin.java");
    assert_eq!(
        lines(&f, JNDI),
        vec![20, 29, 38, 48, 57, 66, 76, 85, 94, 102, 115],
        "{f:?}"
    );
}

#[test]
fn log_injection_flags_concatenated_and_parameterised_messages() {
    let f = scan("java_taint_loginj_vulnerable.java");
    assert_eq!(lines(&f, LOG), vec![12, 18, 22, 27, 34], "{f:?}");
}

#[test]
fn log_injection_ignores_values_with_cr_and_lf_neutralised() {
    let f = scan("java_taint_loginj_safe.java");
    assert_eq!(lines(&f, LOG), Vec::<u64>::new(), "{f:?}");
}

#[test]
fn log_injection_partial_neutralisers_are_still_flagged() {
    let f = scan("java_taint_loginj_unsafe_twin.java");
    assert_eq!(
        lines(&f, LOG),
        vec![12, 17, 22, 27, 32, 37, 43, 48, 53, 65, 74],
        "{f:?}"
    );
}
