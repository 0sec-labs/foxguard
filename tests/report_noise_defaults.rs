//! Report defaults that keep a scan of a typical Spring project readable:
//! findings in test sources are reported at `low` (configurable with
//! `scan.test_code`), browser-served JavaScript is not checked for
//! server-side SSRF, quantum-vulnerable algorithm findings are `low`, and
//! each SARIF rule carries the rule's own description as its title.

use std::path::Path;
use std::process::Command;

const SQL_SOURCE: &str = r#"class Repo {
    void find(java.sql.Statement s, String name) throws Exception {
        s.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
    }
}
"#;

fn write(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().expect("parent")).expect("create dirs");
    std::fs::write(path, content).expect("write file");
}

fn scan(root: &Path, config: Option<&str>, format: &str) -> serde_json::Value {
    let config_path = match config {
        Some(text) => {
            let path = root.join(".foxguard.yml");
            std::fs::write(&path, text).expect("write config");
            path.to_string_lossy().into_owned()
        }
        None => "/dev/null".to_string(),
    };
    let output = Command::new(env!("CARGO_BIN_EXE_foxguard"))
        .args(["--config", &config_path, "-f", format])
        .arg(root)
        .output()
        .expect("run foxguard");
    serde_json::from_slice(&output.stdout).expect("scan output should be JSON")
}

/// (relative file, rule id, severity, tags) for every finding.
fn findings(report: &serde_json::Value, root: &Path) -> Vec<(String, String, String, Vec<String>)> {
    let root = root.to_string_lossy().into_owned();
    let mut out: Vec<_> = report["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .map(|f| {
            let file = f["file"].as_str().unwrap_or_default();
            let rel = file
                .strip_prefix(&root)
                .unwrap_or(file)
                .trim_start_matches('/')
                .to_string();
            let tags = f["tags"]
                .as_array()
                .map(|t| {
                    t.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            (
                rel,
                f["rule_id"].as_str().unwrap_or_default().to_string(),
                f["severity"].as_str().unwrap_or_default().to_string(),
                tags,
            )
        })
        .collect();
    out.sort();
    out
}

fn sql_project() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "src/main/java/app/Repo.java", SQL_SOURCE);
    write(dir.path(), "src/test/java/app/RepoTest.java", SQL_SOURCE);
    write(dir.path(), "src/it/java/app/RepoIT.java", SQL_SOURCE);
    dir
}

fn severity_of(found: &[(String, String, String, Vec<String>)], file: &str) -> Option<String> {
    found
        .iter()
        .find(|(f, rule, _, _)| f == file && rule == "java/no-sql-injection")
        .map(|(_, _, sev, _)| sev.clone())
}

#[test]
fn test_sources_are_reported_low_and_tagged_by_default() {
    let dir = sql_project();
    let found = findings(&scan(dir.path(), None, "json"), dir.path());
    assert_eq!(
        severity_of(&found, "src/main/java/app/Repo.java").as_deref(),
        Some("critical"),
        "{found:?}"
    );
    for test_file in [
        "src/test/java/app/RepoTest.java",
        "src/it/java/app/RepoIT.java",
    ] {
        assert_eq!(
            severity_of(&found, test_file).as_deref(),
            Some("low"),
            "{found:?}"
        );
        assert!(
            found
                .iter()
                .any(|(f, _, _, tags)| f == test_file && tags.iter().any(|t| t == "test-code")),
            "{found:?}"
        );
    }
}

#[test]
fn test_code_policy_keep_and_skip() {
    let dir = sql_project();
    let kept = findings(
        &scan(dir.path(), Some("scan:\n  test_code: keep\n"), "json"),
        dir.path(),
    );
    assert_eq!(
        severity_of(&kept, "src/test/java/app/RepoTest.java").as_deref(),
        Some("critical"),
        "{kept:?}"
    );

    let skipped = findings(
        &scan(dir.path(), Some("scan:\n  test_code: skip\n"), "json"),
        dir.path(),
    );
    assert_eq!(
        skipped
            .iter()
            .map(|(f, _, _, _)| f.as_str())
            .collect::<Vec<_>>(),
        vec!["src/main/java/app/Repo.java"],
        "{skipped:?}"
    );
}

#[test]
fn browser_served_javascript_is_not_server_side_ssrf() {
    let dir = tempfile::tempdir().expect("tempdir");
    let js = "async function load(url) { return fetch(url); }\n";
    for rel in [
        "src/main/resources/static/js/app.js",
        "src/main/resources/lessons/demo/js/demo.js",
        "web/public/app.js",
        "server/proxy.js",
    ] {
        write(dir.path(), rel, js);
    }
    let found = findings(&scan(dir.path(), None, "json"), dir.path());
    let ssrf: Vec<&str> = found
        .iter()
        .filter(|(_, rule, _, _)| rule == "js/no-ssrf")
        .map(|(f, _, _, _)| f.as_str())
        .collect();
    assert_eq!(ssrf, vec!["server/proxy.js"], "{found:?}");
}

#[test]
fn quantum_vulnerable_algorithms_are_low() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        dir.path(),
        "src/main/java/app/Keys.java",
        "class Keys { Object k() throws Exception { return java.security.KeyPairGenerator.getInstance(\"RSA\"); } }\n",
    );
    write(
        dir.path(),
        "src/main/java/app/Keys2.java",
        "import java.security.KeyPairGenerator;\nclass Keys2 { Object k() throws Exception { return KeyPairGenerator.getInstance(\"RSA\"); } }\n",
    );
    let found = findings(&scan(dir.path(), None, "json"), dir.path());
    let pq: Vec<&str> = found
        .iter()
        .filter(|(_, rule, _, _)| rule == "java/pq-vulnerable-crypto")
        .map(|(_, _, sev, _)| sev.as_str())
        .collect();
    assert!(!pq.is_empty(), "{found:?}");
    assert!(pq.iter().all(|sev| *sev == "low"), "{found:?}");
}

#[test]
fn sarif_rule_titles_are_the_rule_description_not_a_result_message() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        dir.path(),
        "src/main/java/app/Ctl.java",
        r#"class Ctl {
    void a(javax.servlet.http.HttpServletRequest request, java.sql.Statement s) throws Exception {
        String id = request.getParameter("id");
        s.executeQuery("SELECT * FROM t WHERE id = '" + id + "'");
    }
}
"#,
    );
    let sarif = scan(dir.path(), None, "sarif");
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .expect("rules array");
    let taint = rules
        .iter()
        .find(|r| r["id"] == "java/taint-sql-injection")
        .expect("taint rule in SARIF");
    assert_eq!(
        taint["shortDescription"]["text"],
        "Untrusted Java servlet or Spring input reaches SQL query sink"
    );
    let result = sarif["runs"][0]["results"]
        .as_array()
        .expect("results")
        .iter()
        .find(|r| r["ruleId"] == "java/taint-sql-injection")
        .expect("taint result");
    assert!(
        result["message"]["text"]
            .as_str()
            .is_some_and(|m| m.contains("'id'") || m.contains("getParameter")),
        "per-result message keeps the specific source: {result}"
    );
}
