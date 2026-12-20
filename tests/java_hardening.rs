//! Fixture-driven tests for the Java XML-parser and deserializer hardening
//! rules. Vulnerable fixtures mark every expected finding with a trailing
//! `// FLAG` comment (`FLAG low`: confidence below 0.5, `FLAG high`: High
//! severity); the set of reported lines must equal the marked lines exactly.
//! Safe fixtures must produce no finding for the rule.

use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn scan_rules(name: &str, rules: &[&str]) -> Vec<serde_json::Value> {
    let output = Command::new(env!("CARGO_BIN_EXE_foxguard"))
        .args(["--config", "/dev/null", "-f", "json"])
        .arg(fixture(name))
        .output()
        .expect("failed to execute foxguard");
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("scan output should be JSON");
    report["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .filter(|f| rules.iter().any(|r| f["rule_id"] == *r))
        .cloned()
        .collect()
}

fn scan_rule(name: &str, rule: &str) -> Vec<serde_json::Value> {
    scan_rules(name, &[rule])
}

/// Lines carrying a `// FLAG` marker, with the marker's qualifier.
fn markers(name: &str) -> Vec<(u64, String)> {
    std::fs::read_to_string(fixture(name))
        .expect("fixture")
        .lines()
        .enumerate()
        .filter_map(|(i, l)| {
            l.split_once("// FLAG")
                .map(|(_, q)| ((i + 1) as u64, q.trim().to_string()))
        })
        .collect()
}

fn assert_matches_markers(name: &str, rule: &str, severity: &str) {
    let findings = scan_rule(name, rule);
    let marked = markers(name);
    let mut got: Vec<u64> = findings
        .iter()
        .map(|f| f["line"].as_u64().unwrap())
        .collect();
    got.sort_unstable();
    let want: Vec<u64> = marked.iter().map(|(l, _)| *l).collect();
    assert_eq!(got, want, "{name}: reported lines differ from FLAG markers");
    for (line, qualifier) in marked {
        let f = findings
            .iter()
            .find(|f| f["line"].as_u64() == Some(line))
            .expect("finding for marked line");
        let confidence = f["confidence"].as_f64().unwrap_or(1.0);
        match qualifier.as_str() {
            "low" => assert!(confidence < 0.5, "{name}:{line} confidence {confidence}"),
            "high" => assert_eq!(f["severity"], "high", "{name}:{line}"),
            _ => {
                assert!(confidence >= 0.5, "{name}:{line} confidence {confidence}");
                assert_eq!(f["severity"], severity, "{name}:{line}");
            }
        }
    }
}

#[test]
fn jaxb_unmarshal_of_a_raw_source_is_flagged() {
    assert_matches_markers(
        "vulnerable_java_jaxb.java",
        "java/xxe-jaxb-unmarshal",
        "medium",
    );
}

#[test]
fn jaxb_unmarshal_of_a_node_or_hardened_reader_is_not_flagged() {
    let f = scan_rule("safe_java_jaxb.java", "java/xxe-jaxb-unmarshal");
    assert!(f.is_empty(), "{f:?}");
}

#[test]
fn deserializer_config_flags_unrestricted_deserializers() {
    assert_matches_markers(
        "vulnerable_java_deser_config.java",
        "java/insecure-deserializer-config",
        "high",
    );
}

#[test]
fn deserializer_config_accepts_allowlists_and_typed_validators() {
    let f = scan_rule(
        "safe_java_deser_config.java",
        "java/insecure-deserializer-config",
    );
    assert!(f.is_empty(), "{f:?}");
}

#[test]
fn object_streams_without_a_class_check_are_flagged() {
    assert_matches_markers(
        "vulnerable_java_deser_streams.java",
        "java/no-unsafe-deserialization",
        "critical",
    );
}

#[test]
fn object_streams_with_a_class_check_or_safe_yaml_are_not_flagged() {
    let f = scan_rule(
        "safe_java_deser_streams.java",
        "java/no-unsafe-deserialization",
    );
    assert!(f.is_empty(), "{f:?}");
}

#[test]
fn a_filter_factory_that_is_not_the_jdks_does_not_restrict() {
    for name in [
        "vulnerable_java_deser_filter_factory_custom_import.java",
        "vulnerable_java_deser_filter_factory_local_types.java",
        "vulnerable_java_deser_filter_factory_same_package.java",
        "vulnerable_java_deser_filter_factory_other_config.java",
        "vulnerable_java_deser_filter_factory_inherited.java",
    ] {
        assert_matches_markers(name, "java/no-unsafe-deserialization", "critical");
    }
}

#[test]
fn a_wildcard_import_does_not_vouch_for_the_filter_factory_without_an_index() {
    assert_matches_markers(
        "vulnerable_java_deser_filter_factory_wildcard_only.java",
        "java/no-unsafe-deserialization",
        "critical",
    );
}

#[test]
fn a_same_package_project_class_beats_the_wildcard_import_of_the_filter_factory() {
    for dir in [
        "java_deser_filter_wildcard_shadow_vulnerable",
        "java_deser_filter_config_shadow_vulnerable",
    ] {
        let reader =
            std::fs::read_to_string(fixture(&format!("{dir}/app/Reader.java"))).expect("fixture");
        let want: Vec<u64> = reader
            .lines()
            .enumerate()
            .filter(|(_, l)| l.contains("// FLAG"))
            .map(|(i, _)| (i + 1) as u64)
            .collect();
        assert_eq!(want.len(), 1);
        let got: Vec<u64> = scan_rule(dir, "java/no-unsafe-deserialization")
            .iter()
            .map(|f| f["line"].as_u64().unwrap())
            .collect();
        assert_eq!(got, want, "{dir}");
    }
    // With a project index and no project class of that name the wildcard is the JDK's.
    let f = scan_rule(
        "java_deser_filter_wildcard_index_safe",
        "java/no-unsafe-deserialization",
    );
    assert!(f.is_empty(), "{f:?}");
}

#[test]
fn the_jdk_filter_factory_by_import_wildcard_or_name_still_restricts() {
    for name in [
        "safe_java_deser_filter_factory_explicit_import.java",
        "safe_java_deser_filter_factory_config_imports.java",
        "safe_java_deser_filter_factory_static_star.java",
        "safe_java_deser_filter_factory_plain_class.java",
    ] {
        let f = scan_rule(name, "java/no-unsafe-deserialization");
        assert!(f.is_empty(), "{name}: {f:?}");
    }
}

#[test]
fn path_sinks_with_a_weak_or_misplaced_guard_are_still_flagged() {
    assert_matches_markers(
        "vulnerable_java_path_guard.java",
        "java/no-path-traversal",
        "high",
    );
}

#[test]
fn path_sinks_behind_a_fail_closed_containment_check_are_not_flagged() {
    let f = scan_rule("safe_java_path_guard.java", "java/no-path-traversal");
    assert!(f.is_empty(), "{f:?}");
}

const PATTERN_RULES: &[&str] = &["java/no-path-traversal", "java/no-ssrf", "java/no-xss"];

#[test]
fn pattern_sinks_keep_reporting_dynamic_paths_urls_and_response_writes() {
    let findings = scan_rules("vulnerable_java_pattern_sinks.java", PATTERN_RULES);
    let mut got: Vec<u64> = findings
        .iter()
        .map(|f| f["line"].as_u64().unwrap())
        .collect();
    got.sort_unstable();
    let want: Vec<u64> = markers("vulnerable_java_pattern_sinks.java")
        .iter()
        .map(|(l, _)| *l)
        .collect();
    assert_eq!(got, want);
}

#[test]
fn pattern_sinks_ignore_fixed_values_derived_urls_and_non_response_writers() {
    let f = scan_rules("safe_java_pattern_sinks.java", PATTERN_RULES);
    assert!(f.is_empty(), "{f:?}");
}

const SCOPED_TYPE_RULES: &[&str] = &[
    "java/no-ssrf",
    "java/no-xss",
    "java/xxe-jaxb-unmarshal",
    "java/insecure-deserializer-config",
    "java/spring-csrf-disabled",
];

#[test]
fn a_same_named_variable_of_another_type_later_in_the_file_does_not_hide_a_sink() {
    let findings = scan_rules("vulnerable_java_scoped_types.java", SCOPED_TYPE_RULES);
    let mut got: Vec<u64> = findings
        .iter()
        .map(|f| f["line"].as_u64().unwrap())
        .collect();
    got.sort_unstable();
    let want: Vec<u64> = markers("vulnerable_java_scoped_types.java")
        .iter()
        .map(|(l, _)| *l)
        .collect();
    assert_eq!(got, want, "{findings:?}");
}

#[test]
fn a_same_named_dangerous_variable_in_another_method_does_not_create_a_finding() {
    let f = scan_rules("safe_java_scoped_types.java", SCOPED_TYPE_RULES);
    assert!(f.is_empty(), "{f:?}");
}
