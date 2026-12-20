//! Fixture-driven tests for `java/no-sql-injection` on Spring JDBC
//! (`JdbcTemplate`, `NamedParameterJdbcTemplate`) and JPA calls whose SQL text
//! is built by concatenation, formatting or a `StringBuilder`, including when
//! the text is assembled in a local variable first. Bound parameters, constant
//! fragments, numeric values and non-SQL `execute` calls must stay silent.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

const SQL: &str = "java/no-sql-injection";
const TAINT_SQL: &str = "java/taint-sql-injection";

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
fn concatenated_and_formatted_sql_reaching_spring_jdbc_and_jpa_is_flagged() {
    let f = scan("java_jdbc_sqli_vulnerable.java");
    // queryForList via local, inline query, StringBuilder ORDER BY,
    // String.format, formatted, `+=` local, update, execute, batchUpdate,
    // NamedParameterJdbcTemplate, createQuery via local, createNativeQuery.
    assert_eq!(
        lines(&f, SQL),
        vec![20, 24, 30, 34, 38, 44, 48, 52, 53, 57, 62, 66],
        "{f:?}"
    );
}

#[test]
fn bound_parameters_constants_and_non_sql_execute_are_not_flagged() {
    let f = scan("java_jdbc_sqli_safe.java");
    assert_eq!(lines(&f, SQL), Vec::<u64>::new(), "{f:?}");
    assert_eq!(lines(&f, TAINT_SQL), Vec::<u64>::new(), "{f:?}");
}
