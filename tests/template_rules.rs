//! Fixture-driven tests for the FreeMarker and JSP template rules (issue #641).
//! Each family has a vulnerable fixture whose finding lines are pinned, a safe
//! fixture that must stay silent, and an unsafe-twin fixture carrying a
//! look-alike mitigation that does not cover the sink, so it must still fire.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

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

fn expect(name: &str, expected: &[(&str, &[u64])]) {
    let got = scan(name);
    let want: BTreeMap<String, Vec<u64>> = expected
        .iter()
        .map(|(rule, lines)| (rule.to_string(), lines.to_vec()))
        .collect();
    assert_eq!(got, want, "{name}");
}

#[test]
fn freemarker_vulnerable_fixture() {
    expect(
        "template_ftl_vulnerable.ftlh",
        &[
            ("ftl/no-esc-output", &[4, 5, 7, 8]),
            ("ftl/template-injection-eval", &[10, 11]),
            ("ftl/dangerous-new", &[12, 13, 14]),
            ("ftl/dynamic-include", &[15, 16]),
        ],
    );
    expect(
        "template_ftl_plain_vulnerable.ftl",
        &[("ftl/autoescape-disabled-request-output", &[2, 3, 8])],
    );
}

#[test]
fn freemarker_safe_fixtures_are_silent() {
    expect("template_ftl_safe.ftlh", &[]);
    expect("template_ftl_plain_safe.ftl", &[]);
}

#[test]
fn freemarker_unsafe_twins_still_fire() {
    expect(
        "template_ftl_unsafe_twin.ftlh",
        &[
            ("ftl/no-esc-output", &[4, 5, 7]),
            ("ftl/template-injection-eval", &[9]),
            ("ftl/dangerous-new", &[10]),
            ("ftl/dynamic-include", &[11]),
        ],
    );
    expect(
        "template_ftl_plain_unsafe_twin.ftl",
        &[("ftl/autoescape-disabled-request-output", &[2, 3])],
    );
}

#[test]
fn jsp_vulnerable_fixture() {
    expect(
        "template_jsp_vulnerable.jsp",
        &[
            ("jsp/scriptlet-output-xss", &[10, 11, 12]),
            ("jsp/el-output-xss", &[13, 14, 15, 16]),
            ("jsp/dynamic-include", &[17, 18, 19, 21]),
            ("jsp/c-import-request", &[20]),
            ("jsp/scriptlet-command-injection", &[22, 23]),
            ("jsp/scriptlet-sql-injection", &[24, 25]),
        ],
    );
}

#[test]
fn jsp_safe_fixtures_are_silent() {
    expect("template_jsp_safe.jsp", &[]);
    // isELIgnored="true" turns EL into literal text.
    expect("template_jsp_el_ignored.jsp", &[]);
}

#[test]
fn jsp_unsafe_twin_still_fires() {
    expect(
        "template_jsp_unsafe_twin.jsp",
        &[
            ("jsp/scriptlet-output-xss", &[5, 6]),
            ("jsp/el-output-xss", &[7, 8]),
            ("jsp/scriptlet-command-injection", &[9]),
            ("jsp/scriptlet-sql-injection", &[10]),
            ("jsp/c-import-request", &[11]),
            ("jsp/dynamic-include", &[12]),
        ],
    );
}
