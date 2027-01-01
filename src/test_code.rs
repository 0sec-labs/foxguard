//! Test-source handling (`scan.test_code` in `.foxguard.yml`): which files are
//! test sources, and what happens to their findings.

use crate::config::FoxguardConfig;
use crate::{Finding, Severity};
use serde::Deserialize;
use std::path::{Path, PathBuf};

/// Handling of findings in test sources, `scan.test_code` in the config.
///
/// Test code is not deployed, and test fixtures hold fake credentials,
/// throwaway keys and fixed paths on purpose, so by default its findings are
/// reported at `low` and tagged `test-code`: still visible, but no longer
/// counted with production `high` and `critical` findings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TestCodePolicy {
    /// Report test-code findings at `low` (the default).
    #[default]
    Low,
    /// Report test-code findings at the rule's own severity.
    Keep,
    /// Drop test-code findings.
    Skip,
}

/// Tag added to findings in test sources.
pub const TEST_CODE_TAG: &str = "test-code";

/// Apply `scan.test_code` (default [`TestCodePolicy::Low`]) to findings whose
/// file lies in test sources below `scan_root`. Only the directories between
/// the scan root and the file count, so scanning a single file, or a checkout
/// that itself lives under a `test/` directory, changes nothing.
pub fn apply_test_code_policy(
    findings: &mut Vec<Finding>,
    config: Option<&FoxguardConfig>,
    scan_root: &Path,
) {
    let policy = config.map_or(TestCodePolicy::default(), |c| c.scan.test_code);
    if policy == TestCodePolicy::Keep {
        return;
    }
    let in_tests = |f: &Finding| is_test_source_path(&path_below(Path::new(&f.file), scan_root));
    match policy {
        TestCodePolicy::Keep => {}
        TestCodePolicy::Skip => findings.retain(|f| !in_tests(f)),
        TestCodePolicy::Low => {
            for finding in findings.iter_mut() {
                if in_tests(finding) {
                    finding.severity = finding.severity.min(Severity::Low);
                    if !finding.tags.iter().any(|t| t == TEST_CODE_TAG) {
                        finding.tags.push(TEST_CODE_TAG.to_string());
                    }
                }
            }
        }
    }
}

fn path_below(path: &Path, root: &Path) -> PathBuf {
    if let Ok(rel) = path.strip_prefix(root) {
        return rel.to_path_buf();
    }
    if let (Ok(p), Ok(r)) = (path.canonicalize(), root.canonicalize()) {
        if let Ok(rel) = p.strip_prefix(&r) {
            return rel.to_path_buf();
        }
    }
    // Not below the root (e.g. a single-file scan): nothing to judge.
    PathBuf::new()
}

/// True for a path (relative to the scan root) in test sources: a Maven or
/// Gradle test source set (`src/test/`, `src/it/`, `src/integrationTest/`,
/// `src/testFixtures/`), a `test/`, `tests/` or `__tests__/` directory, or a
/// file named like a test (`FooTest.java`, `FooIT.java`, `foo_test.go`,
/// `test_foo.py`, `foo.test.ts`, `foo.spec.js`, `foo_spec.rb`).
pub fn is_test_source_path(rel: &Path) -> bool {
    let normalized = format!("/{}", rel.to_string_lossy().replace('\\', "/"));
    if ["/src/it/", "/src/integrationTest/", "/src/testFixtures/"]
        .iter()
        .any(|dir| normalized.contains(dir))
    {
        return true;
    }
    let in_test_dir = rel.parent().is_some_and(|dir| {
        dir.components().any(|c| {
            matches!(
                c,
                std::path::Component::Normal(name)
                    if matches!(name.to_str(), Some("test" | "tests" | "__tests__"))
            )
        })
    });
    if in_test_dir {
        return true;
    }
    let Some(name) = rel.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let (stem, ext) = name.rsplit_once('.').unwrap_or((name, ""));
    match ext {
        "java" | "kt" | "scala" | "groovy" | "cs" | "php" | "swift" => {
            stem.ends_with("Test") || stem.ends_with("Tests") || stem.ends_with("IT")
        }
        "go" => stem.ends_with("_test"),
        "py" => stem.starts_with("test_") || stem.ends_with("_test"),
        "rb" => stem.ends_with("_spec") || stem.ends_with("_test"),
        "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" => {
            stem.ends_with(".test") || stem.ends_with(".spec")
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding_with_rule_and_file(rule_id: &str, file: &str) -> Finding {
        serde_json::from_value(serde_json::json!({
            "rule_id": rule_id, "severity": "high", "cwe": null, "description": "test",
            "file": file, "line": 1, "column": 1, "end_line": 1, "end_column": 1,
            "snippet": "x"
        }))
        .expect("finding")
    }

    #[test]
    fn test_source_paths() {
        for test in [
            "src/test/java/app/RepoTest.java",
            "module/src/test/resources/app.properties",
            "src/it/java/app/Flow.java",
            "src/integrationTest/kotlin/Flow.kt",
            "tests/test_api.py",
            "pkg/server_test.go",
            "web/src/__tests__/app.js",
            "web/src/app.spec.ts",
            "lib/app.test.js",
            "spec/models/user_spec.rb",
            "app/src/main/java/app/RepoIT.java",
        ] {
            assert!(is_test_source_path(Path::new(test)), "{test}");
        }
        for prod in [
            "src/main/java/app/Repo.java",
            "src/main/java/app/Testimonial.java",
            "src/main/java/app/it/Billing.java",
            "pkg/server.go",
            "app/latest.py",
            "web/src/contest.js",
            "Repo.java",
            "",
        ] {
            assert!(!is_test_source_path(Path::new(prod)), "{prod}");
        }
    }

    #[test]
    fn test_code_policy_is_relative_to_the_scan_root() {
        let mut findings = vec![
            finding_with_rule_and_file("java/x", "repo/src/test/java/ATest.java"),
            finding_with_rule_and_file("java/x", "repo/src/main/java/A.java"),
        ];
        apply_test_code_policy(&mut findings, None, Path::new("repo"));
        assert_eq!(findings[0].severity, Severity::Low);
        assert!(findings[0].tags.iter().any(|t| t == TEST_CODE_TAG));
        assert_eq!(findings[1].severity, Severity::High);

        // A checkout that itself lives under `tests/` is not test code.
        let mut findings = vec![finding_with_rule_and_file(
            "java/x",
            "tests/checkout/src/main/java/A.java",
        )];
        apply_test_code_policy(&mut findings, None, Path::new("tests/checkout"));
        assert_eq!(findings[0].severity, Severity::High);
    }
}
