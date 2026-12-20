//! A name that is absent from the project index proves nothing unless the index covers every Java
//! file of the project. A change-limited scan (`--changed-files-from`, `--diff`) indexes only the
//! files it names, so a wildcard-imported JDK type or a simple encoder name is not trusted there;
//! a full scan keeps trusting them when no project class has the name.

use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

/// `(file name, line)` of every finding of the two rules, scanning `dir` fully or limited to the
/// root-relative `changed` files.
fn scan(dir: &str, changed: Option<&[&str]>) -> Vec<(String, u64)> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_foxguard"));
    cmd.args(["--config", "/dev/null"]).arg(fixture(dir));
    let list = tempfile::NamedTempFile::new().expect("list file");
    if let Some(files) = changed {
        std::fs::write(list.path(), files.join("\n")).expect("write list");
        cmd.arg("--changed-files-from").arg(list.path());
    }
    let output = cmd.args(["-f", "json"]).output().expect("run foxguard");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON report");
    let mut out: Vec<(String, u64)> = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter(|f| {
            matches!(
                f["rule_id"].as_str(),
                Some("java/no-unsafe-deserialization" | "java/taint-xss")
            )
        })
        .map(|f| {
            (
                f["file"]
                    .as_str()
                    .unwrap_or("")
                    .rsplit('/')
                    .next()
                    .unwrap_or("")
                    .to_string(),
                f["line"].as_u64().unwrap_or(0),
            )
        })
        .collect();
    out.sort();
    out
}

/// The lines carrying `// FLAG` in `dir/file`.
fn flagged(dir: &str, file: &str) -> Vec<(String, u64)> {
    std::fs::read_to_string(fixture(&format!("{dir}/{file}")))
        .expect("fixture")
        .lines()
        .enumerate()
        .filter(|(_, l)| l.contains("// FLAG"))
        .map(|(i, _)| (file.rsplit('/').next().unwrap().to_string(), (i + 1) as u64))
        .collect()
}

fn expected(dir: &str, files: &[&str]) -> Vec<(String, u64)> {
    let mut out: Vec<_> = files.iter().flat_map(|f| flagged(dir, f)).collect();
    out.sort();
    out
}

const CHANGED: [&str; 2] = ["app/Reader.java", "app/Page.java"];

#[test]
fn a_change_limited_scan_cannot_rule_out_an_unchanged_shadowing_class() {
    // The fake `ObjectInputFilter` and `Encode` are in files the scan does not name.
    let dir = "java_incomplete_index_vulnerable";
    let want = expected(dir, &CHANGED);
    assert_eq!(want.len(), 2);
    assert_eq!(scan(dir, Some(&CHANGED)), want);
    // The full scan sees them and reports the same lines.
    assert_eq!(scan(dir, None), want);
}

#[test]
fn a_full_scan_trusts_the_wildcard_and_the_encoder_when_no_project_class_shadows_them() {
    let dir = "java_incomplete_index_safe";
    assert_eq!(scan(dir, None), vec![]);
    // The same two files in a change-limited scan are not provably safe and are reported.
    assert_eq!(scan(dir, Some(&CHANGED)).len(), 2);
}

#[test]
fn an_import_written_with_a_unicode_escape_makes_the_import_list_untrusted() {
    let dir = "java_escaped_import_vulnerable";
    let want = expected(dir, &CHANGED);
    assert_eq!(want.len(), 2);
    assert_eq!(scan(dir, None), want);
}

#[test]
fn a_project_type_named_java_cannot_spoof_the_jdk_filter_factory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = dir.path().join("app");
    std::fs::create_dir_all(&app).expect("mkdir");
    std::fs::write(app.join("java.java"), "package app; public class java {}").expect("write");
    std::fs::write(
        app.join("Reader.java"),
        "package app;\nimport java.io.*;\npublic class Reader {\n    Object read(InputStream in) throws Exception {\n        ObjectInputStream ois = new ObjectInputStream(in);\n        ois.setObjectInputFilter(java.io.ObjectInputFilter.Config.createFilter(\"com.acme.*;!*\"));\n        return ois.readObject();\n    }\n}\n",
    )
    .expect("write");
    let output = Command::new(env!("CARGO_BIN_EXE_foxguard"))
        .args(["--config", "/dev/null", "-f", "json"])
        .arg(dir.path())
        .output()
        .expect("run foxguard");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON report");
    let hits = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter(|f| f["rule_id"].as_str() == Some("java/no-unsafe-deserialization"))
        .count();
    assert_eq!(hits, 1);
}

fn deser_hits(files: &[(&str, &str)], max_file_size: Option<&str>) -> usize {
    let dir = tempfile::tempdir().expect("tempdir");
    for (name, body) in files {
        std::fs::write(dir.path().join(name), body).expect("write");
    }
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_foxguard"));
    cmd.args(["--config", "/dev/null", "-f", "json"]);
    if let Some(size) = max_file_size {
        cmd.args(["--max-file-size", size]);
    }
    let output = cmd.arg(dir.path()).output().expect("run foxguard");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON report");
    report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter(|f| f["rule_id"].as_str() == Some("java/no-unsafe-deserialization"))
        .count()
}

const READER_BODY: &str = "ObjectInputStream ois = new ObjectInputStream(in); ois.setObjectInputFilter(java.io.ObjectInputFilter.Config.createFilter(\"com.acme.*;!*\")); return ois.readObject();";

#[test]
fn a_variable_named_java_cannot_spoof_the_jdk_filter_factory() {
    let reader = format!(
        "import java.io.*;\npublic class Reader {{ static class J {{ Object createFilter(String s) {{ return null; }} }} Object read(InputStream in, J java) throws Exception {{ {READER_BODY} }} }}\n"
    );
    let other = "public class Other {}\n";
    assert_eq!(
        deser_hits(&[("Reader.java", &reader), ("Other.java", other)], None),
        1
    );
}

#[test]
fn an_oversized_file_may_declare_a_type_named_java_past_the_size_limit() {
    // The shadowing `java` class sits after the readable prefix of an oversized file, so the
    // index cannot rule it out and must not trust the qualified JDK reference.
    let reader = format!(
        "package app;\nimport java.io.*;\npublic class Reader {{ Object read(InputStream in) throws Exception {{ {READER_BODY} }} }}\n"
    );
    let big = format!("package app;\n// {}\nclass java {{}}\n", "x".repeat(6000));
    assert_eq!(
        deser_hits(
            &[("Reader.java", &reader), ("Big.java", &big)],
            Some("4000")
        ),
        1
    );
}

#[test]
fn an_incomplete_index_does_not_trust_the_qualified_jdk_filter_factory() {
    // A change-limited scan names only Reader.java; the unchanged `java` class is invisible.
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("java.java"), "public class java {}").expect("write");
    std::fs::write(
        dir.path().join("Reader.java"),
        format!("import java.io.*;\npublic class Reader {{ Object read(InputStream in) throws Exception {{ {READER_BODY} }} }}\n"),
    )
    .expect("write");
    let list = dir.path().join("changed.txt");
    std::fs::write(&list, "Reader.java").expect("write list");
    let output = Command::new(env!("CARGO_BIN_EXE_foxguard"))
        .args([
            "--config",
            "/dev/null",
            "-f",
            "json",
            "--changed-files-from",
        ])
        .arg(&list)
        .arg(dir.path())
        .output()
        .expect("run foxguard");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON report");
    let hits = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter(|f| f["rule_id"].as_str() == Some("java/no-unsafe-deserialization"))
        .count();
    assert_eq!(hits, 1);
}

#[test]
fn a_qualified_name_is_trusted_only_when_no_project_type_can_obscure_a_segment() {
    // In an expression a type beats a package (JLS 6.4.2): an unchanged project class named
    // `java`, `org` or `java.io` obscures `java.io.ObjectInputFilter.Config` and
    // `org.owasp.encoder.Encode`, so each use is reported in the full scan too.
    let dir = "java_fqn_hidden_vulnerable";
    let want = expected(dir, &CHANGED);
    assert_eq!(want.len(), 2);
    assert_eq!(scan(dir, Some(&CHANGED)), want);
    assert_eq!(scan(dir, None), want);
    let dir = "java_fqn_io_vulnerable";
    let want = expected(dir, &["app/Reader.java"]);
    assert_eq!(want.len(), 1);
    assert_eq!(scan(dir, Some(&["app/Reader.java"])), want);
    assert_eq!(scan(dir, None), want);
}

#[test]
fn a_duplicated_project_class_named_like_a_package_segment_hides_the_qualified_name() {
    // Two generated copies of `java.io` are dropped from the index (the name is unknowable) and
    // only recorded as shadowed; every segment of the qualified name must be checked.
    let dir = "java_fqn_duplicated_vulnerable";
    let want = expected(dir, &CHANGED);
    assert_eq!(want.len(), 2);
    assert_eq!(scan(dir, Some(&CHANGED)), want);
    assert_eq!(scan(dir, None), want);
}

#[test]
fn a_qualified_name_needs_a_complete_index_and_an_import_does_not() {
    // Full scan, no such type: the qualified forms are the JDK's and the library's.
    assert_eq!(scan("java_fqn_safe", None), vec![]);
    // The same code in a change-limited scan cannot rule out an unchanged `java` class.
    assert_eq!(scan("java_fqn_safe", Some(&CHANGED)).len(), 2);
    // The explicit-import form is trusted in both.
    assert_eq!(scan("java_fqn_import_safe", None), vec![]);
    assert_eq!(scan("java_fqn_import_safe", Some(&CHANGED)), vec![]);
}
