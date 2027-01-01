//! Fixture-driven tests for the Java XXE, reflected XSS and open redirect
//! taint rules. Each family has a vulnerable fixture (its sinks and the
//! UNSAFE TWINS of every suppression, counted exactly) and a safe fixture that
//! must stay silent for that rule.

use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn lines(name: &str, rule: &str) -> Vec<u64> {
    let output = Command::new(env!("CARGO_BIN_EXE_foxguard"))
        .args(["--config", "/dev/null", "-f", "json"])
        .arg(fixture(name))
        .output()
        .expect("failed to execute foxguard");
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("scan output should be JSON");
    let mut out: Vec<u64> = report["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .filter(|f| f["rule_id"].as_str() == Some(rule))
        .map(|f| f["line"].as_u64().unwrap_or(0))
        .collect();
    out.sort_unstable();
    out
}

#[test]
fn xxe_flags_every_unhardened_factory_and_each_unsafe_twin() {
    let l = lines("vulnerable_java_taint_xxe.java", "java/taint-xxe");
    assert_eq!(l.len(), 15, "{l:?}");
}

#[test]
fn xxe_ignores_hardened_untrusted_and_unresolvable_factories() {
    let l = lines("safe_java_taint_xxe.java", "java/taint-xxe");
    assert!(l.is_empty(), "{l:?}");
}

#[test]
fn xxe_taint_and_creation_rules_both_flag_the_unhardened_twin() {
    // `otherFactoryHardened` hardens a different factory: neither rule is
    // silenced by it any more.
    assert!(!lines("vulnerable_java_taint_xxe.java", "java/no-xxe").is_empty());
    assert!(!lines("vulnerable_java_taint_xxe.java", "java/taint-xxe").is_empty());
}

#[test]
fn xss_flags_every_unencoded_write_and_each_unsafe_twin() {
    let l = lines("vulnerable_java_taint_xss.java", "java/taint-xss");
    assert_eq!(l.len(), 34, "{l:?}");
}

#[test]
fn xss_trusts_an_encoder_by_its_exact_qualified_name_only() {
    // Fully qualified project types, split-package classes and look-alike library packages
    // are reported; the real libraries (by import or fully qualified) are not.
    let l = lines("java_xss_encoder_trust_vulnerable", "java/taint-xss");
    let mut expected: Vec<u64> = ["app/Page.java", "app/Split.java"]
        .iter()
        .flat_map(|f| {
            std::fs::read_to_string(fixture(&format!("java_xss_encoder_trust_vulnerable/{f}")))
                .expect("fixture")
                .lines()
                .enumerate()
                .filter(|(_, x)| x.contains("// FLAG"))
                .map(|(i, _)| (i + 1) as u64)
                .collect::<Vec<_>>()
        })
        .collect();
    expected.sort_unstable();
    assert_eq!(expected.len(), 4);
    assert_eq!(l, expected, "{l:?}");
    let l = lines("java_xss_encoder_trust_safe", "java/taint-xss");
    assert!(l.is_empty(), "{l:?}");
}

#[test]
fn xss_does_not_trust_a_simple_encoder_name_the_index_cannot_resolve() {
    // An ambiguous wildcard pair, a duplicated class and an unreadable project file named like
    // a library encoder may all be project classes: each marked line is reported.
    for dir in [
        "java_xss_encoder_ambiguous_vulnerable",
        "java_xss_encoder_duplicated_vulnerable",
        "java_xss_encoder_unreadable_vulnerable",
        "java_xss_encoder_unreadable_class_vulnerable",
        "java_xss_encoder_unreadable_commented_vulnerable",
    ] {
        let page =
            std::fs::read_to_string(fixture(&format!("{dir}/app/Page.java"))).expect("fixture");
        let expected: Vec<u64> = page
            .lines()
            .enumerate()
            .filter(|(_, l)| l.contains("// FLAG"))
            .map(|(i, _)| (i + 1) as u64)
            .collect();
        assert_eq!(expected.len(), 1);
        let l = lines(dir, "java/taint-xss");
        assert_eq!(l, expected, "{dir}: {l:?}");
    }
}

#[test]
fn xss_does_not_trust_a_project_wrapper_that_inherits_its_encoder() {
    // A wrapper that declares no encoder of that name (it inherits an unescaped one), and one
    // whose encoder delegates to an inherited helper, stay reported.
    let page = std::fs::read_to_string(fixture(
        "java_xss_encoder_inherited_vulnerable/app/Page.java",
    ))
    .expect("fixture");
    let expected: Vec<u64> = page
        .lines()
        .enumerate()
        .filter(|(_, l)| l.contains("// FLAG"))
        .map(|(i, _)| (i + 1) as u64)
        .collect();
    assert_eq!(expected.len(), 2);
    let l = lines("java_xss_encoder_inherited_vulnerable", "java/taint-xss");
    assert_eq!(l, expected, "{l:?}");
}

#[test]
fn xss_does_not_trust_an_encoder_name_declared_with_unicode_escapes() {
    // Java translates `\uXXXX` before lexing, so a project class can be declared as
    // `class Name` or `class Encode`; each library name it hides is reported.
    let page = std::fs::read_to_string(fixture(
        "java_xss_encoder_unicode_escape_vulnerable/app/Page.java",
    ))
    .expect("fixture");
    let expected: Vec<u64> = page
        .lines()
        .enumerate()
        .filter(|(_, l)| l.contains("// FLAG"))
        .map(|(i, _)| (i + 1) as u64)
        .collect();
    assert_eq!(expected.len(), 4);
    let l = lines(
        "java_xss_encoder_unicode_escape_vulnerable",
        "java/taint-xss",
    );
    assert_eq!(l, expected, "{l:?}");
    let l = lines("java_xss_encoder_unicode_escape_safe", "java/taint-xss");
    assert!(l.is_empty(), "{l:?}");
}

#[test]
fn xss_ignores_encoded_constant_replaced_helper_encoded_and_file_writers() {
    let l = lines("safe_java_taint_xss.java", "java/taint-xss");
    assert!(l.is_empty(), "{l:?}");
}

#[test]
fn open_redirect_flags_every_sink_and_each_unsafe_twin() {
    let l = lines(
        "vulnerable_java_taint_redirect.java",
        "java/taint-open-redirect",
    );
    assert_eq!(l.len(), 20, "{l:?}");
}

#[test]
fn open_redirect_ignores_allow_listed_fixed_and_unrelated_values() {
    let l = lines("safe_java_taint_redirect.java", "java/taint-open-redirect");
    assert!(l.is_empty(), "{l:?}");
}

#[test]
fn yaml_load_flags_unsafe_receivers_and_skips_safe_constructor() {
    let l = lines(
        "vulnerable_java_taint_yaml.java",
        "java/taint-unsafe-deserialization",
    );
    assert_eq!(l.len(), 4, "{l:?}");
    let l = lines(
        "safe_java_taint_yaml.java",
        "java/taint-unsafe-deserialization",
    );
    assert!(l.is_empty(), "{l:?}");
}
