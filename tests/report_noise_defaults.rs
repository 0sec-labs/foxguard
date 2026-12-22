//! Report defaults that keep a scan of a typical Spring project readable:
//! test sources are omitted by default and low in strict unless configured
//! with `scan.test_code`, browser-served JavaScript is not checked for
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
fn profiles_distinguish_test_sources_from_production() {
    let dir = sql_project();
    let default = findings(&scan(dir.path(), None, "json"), dir.path());
    assert_eq!(
        severity_of(&default, "src/main/java/app/Repo.java").as_deref(),
        Some("critical")
    );
    assert!(default
        .iter()
        .all(|(path, ..)| path.starts_with("src/main/")));
    let found = findings(
        &scan(dir.path(), Some("scan:\n  profile: strict\n"), "json"),
        dir.path(),
    );
    let explicit_low = findings(
        &scan(dir.path(), Some("scan:\n  test_code: low\n"), "json"),
        dir.path(),
    );
    assert_eq!(found, explicit_low);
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
fn profile_selection_preserves_independent_risks_and_rule_overrides() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "lib.rs",
        r#"fn inspect(s: &str) {
    let bits = unsafe { std::mem::transmute(1.0f32) };
    let file = File::open(Path::new(s));
}
fn wrap(s: &str) -> PathBuf {
    PathBuf::from(s)
}"#,
    );
    let run = |config: &str, extra: &[&str]| {
        write(dir.path(), ".foxguard.yml", config);
        let out = Command::new(env!("CARGO_BIN_EXE_foxguard"))
            .current_dir(dir.path())
            .args(["-f", "json"])
            .args(extra)
            .arg(".")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{:?}", out.stderr);
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                (
                    f["rule_id"].as_str().unwrap().to_owned(),
                    f["line"].as_u64().unwrap(),
                )
            })
            .collect::<Vec<_>>()
    };
    let default = run("scan: {}\n", &[]);
    assert!(default.contains(&("rs/transmute-usage".into(), 2)));
    assert!(default.contains(&("rs/no-path-traversal".into(), 3)));
    assert!(!default.contains(&("rs/no-path-traversal".into(), 6)));
    assert!(!default.iter().any(|(id, _)| id == "rs/unsafe-block"));
    let strict = run("scan:\n  profile: default\n", &["--profile", "strict"]);
    assert!(strict.contains(&("rs/unsafe-block".into(), 2)));
    assert!(strict.contains(&("rs/no-path-traversal".into(), 6)));
    assert!(default.iter().all(|hit| strict.contains(hit)));
    assert_eq!(
        run("scan:\n  profile: strict\n", &["--profile", "default"]),
        default
    );
    assert_eq!(
        run("scan:\n  enable_rules: [rs/unsafe-block]\n", &[]),
        [("rs/unsafe-block".into(), 2)]
    );
    assert_eq!(
        run(
            "scan:\n  severity_overrides:\n    rs/unsafe-block: critical\n",
            &["--severity", "critical"]
        ),
        [("rs/unsafe-block".into(), 2)]
    );
}

#[test]
fn default_does_not_hide_requested_external_rules_in_tests() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "tests/demo.py", "eval(x)\n");
    write(dir.path(), "checks.yml", "rules:\n  - id: explicit-eval\n    languages: [python]\n    message: check eval\n    severity: WARNING\n    pattern: eval($X)\n");
    let found = findings(
        &scan(dir.path(), Some("scan:\n  rules: checks.yml\n"), "json"),
        dir.path(),
    );
    assert!(found
        .iter()
        .any(|(_, id, ..)| id == "semgrep/explicit-eval"));
    assert!(!found.iter().any(|(_, id, ..)| id == "py/no-eval"));
}

#[test]
fn baseline_only_captures_findings_in_the_selected_profile() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "lib.rs",
        "fn read(p: *const u8) -> u8 { unsafe { *p } }\n",
    );
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_foxguard"))
            .current_dir(dir.path())
            .args(args)
            .args(["--config", "/dev/null", "lib.rs"])
            .output()
            .unwrap()
    };
    assert_eq!(run(&[]).status.code(), Some(0));
    assert!(run(&["baseline", "--output", "base.json"]).status.success());
    assert_eq!(
        run(&["--profile", "strict", "--baseline", "base.json"])
            .status
            .code(),
        Some(1)
    );
    assert!(
        run(&["baseline", "--profile", "strict", "--output", "full.json"])
            .status
            .success()
    );
    assert_eq!(
        run(&["--profile", "strict", "--baseline", "full.json"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(run(&["--profile", "unknown"]).status.code(), Some(2));
    write(dir.path(), ".foxguard.yml", "scan:\n  profile: unknown\n");
    let invalid = Command::new(env!("CARGO_BIN_EXE_foxguard"))
        .current_dir(dir.path())
        .arg(".")
        .output()
        .unwrap();
    assert_eq!(invalid.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("unknown"));
}

#[test]
fn profiles_keep_path_and_destination_evidence_separate() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "lib.rs",
        r#"fn run(args: &ScanArgs) {
    validate(Path::new(&args.path));
    File::open(Path::new(&args.path));
    let args = request();
    validate(Path::new(&args.path));
}
fn web(args: &Request) {
    validate(Path::new(&args.path));
}"#,
    );
    write(
        dir.path(),
        "app.js",
        r#"const FIXED = 'https://example.test';
const configured = process.env.BASE || FIXED;
fetch(configured);
const override = process.env.BASE || req.query.target;
fetch(override);
function request(process) { const url = process.env.BASE; fetch(url); }
"#,
    );
    write(
        dir.path(),
        "read.sh",
        r#"#!/bin/bash
TOOL="${TOOL:-helper}"
trap 'rm -rf "$tmp"' EXIT
show() {
    local name="$1"
    cat "$base/$name"
    cp "$1" "$2"
    shift
    cat "$1"
}
show fixed.txt "$input"
"$TOOL" "$@"
"#,
    );
    let locations = |profile: &str, id: &str| {
        let report = scan(
            dir.path(),
            Some(&format!("scan:\n  profile: {profile}\n")),
            "json",
        );
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["rule_id"] == id)
            .map(|f| f["line"].as_u64().unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(locations("default", "rs/no-path-traversal"), [3, 5, 8]);
    assert_eq!(locations("strict", "rs/no-path-traversal"), [2, 3, 5, 8]);
    assert_eq!(locations("default", "js/no-ssrf"), [5, 6]);
    assert_eq!(locations("strict", "js/no-ssrf"), [3, 5, 6]);
    assert_eq!(locations("default", "bash/taint-path-traversal"), [7, 9]);
    assert_eq!(locations("strict", "bash/taint-path-traversal"), [6, 7, 9]);
}

fn locations(report: &serde_json::Value, rule: &str) -> Vec<u64> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == rule)
        .map(|f| f["line"].as_u64().unwrap())
        .collect()
}

fn assert_origin(report: &serde_json::Value, id: &str, line: u64, source: &str, confidence: f64) {
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == id && f["line"] == line)
        .unwrap_or_else(|| panic!("missing {id}:{line}: {:?}", locations(report, id)));
    assert!(
        (finding["confidence"].as_f64().unwrap() - confidence).abs() < 0.001,
        "{finding}"
    );
    assert!(
        finding["tags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t == source),
        "{finding}"
    );
}

#[test]
fn source_confidence_preserves_mixed_inputs_and_higher_confidence_sinks() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "client.js",
        r#"const endpoint = process.env.ENDPOINT;
const user = request.query.host;
fetch(endpoint);
fetch(process.argv[2]);
fetch(user);
fetch(process.env.URL || user);
fetch(process.env.URL || unknown);
fetch(endpoint); fetch(user);
fetch(user); fetch(endpoint);
const endpointFor = () => "https://example.test";
fetch(endpointFor());
fetch(process.env[request.query.key]);
fetch(opaque);
fs.readFileSync(`${process.argv[2]}/data`);
fs.writeFileSync(`${process.argv[2]}/data`, content);
fs.readFileSync(`${process.env.ROOT}/${request.params.name}`);
process.exitCode = 1;
"#,
    );
    let id = "js/no-ssrf";
    let strict = scan(root, Some("scan:\n  profile: strict\n"), "json");
    assert_origin(&strict, id, 3, "source:environment", 0.40);
    assert_origin(&strict, id, 4, "source:cli", 0.45);
    for line in [5, 6, 8, 9, 12] {
        assert_origin(&strict, id, line, "source:request", 1.0);
    }
    assert_origin(&strict, id, 7, "source:unknown", 0.70);
    assert_origin(&strict, id, 11, "source:internal", 0.30);
    assert_origin(&strict, id, 13, "source:unknown", 0.70);
    let default = scan(root, None, "json");
    assert_eq!(locations(&default, id), [5, 6, 7, 8, 9, 12, 13]);
    assert_eq!(locations(&default, "js/no-path-traversal"), [15, 16]);
    assert_origin(&default, "js/no-path-traversal", 16, "source:request", 1.0);
    let filtered = scan(
        root,
        Some("scan:\n  profile: strict\n  min_confidence: 0.7\n"),
        "json",
    );
    assert_eq!(locations(&filtered, id), [5, 6, 7, 8, 9, 12, 13]);
    let filtered = scan(root, Some("scan:\n  min_confidence: 0.8\n"), "json");
    assert_eq!(locations(&filtered, id), [5, 6, 8, 9, 12]);
    let overridden = scan(
        root,
        Some("scan:\n  severity_overrides:\n    js/no-ssrf: critical\n"),
        "json",
    );
    assert_eq!(locations(&overridden, id), locations(&strict, id));
}

#[test]
fn python_configuration_reads_not_writes_or_dynamic_fallbacks() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "worker.py",
        r#"import os
import sys
import requests
p = sys.argv[1]
open(p)
open(f"{p}/data", "rb")
open(p, mode="w")
os.unlink(p)
open(p, **kwargs)
conf = os.environ["DEST"]
open(conf, encoding="utf-8")
open(conf, "r"); open(conf, "w")
requests.get(os.getenv("BASE", "https://example.test") + "/path")
requests.get(os.getenv("BASE", request.args["url"]))
mixed = p + unknown
open(mixed)
untrusted = input()
open(untrusted)
name = request.form.get("path")
open(name)
open(p); open(conf, "w")
"#,
    );
    let id = "py/no-path-traversal";
    let strict = scan(root, Some("scan:\n  profile: strict\n"), "json");
    assert_origin(&strict, id, 5, "source:cli", 0.45);
    assert_origin(&strict, id, 11, "source:environment", 0.40);
    assert_origin(&strict, id, 16, "source:unknown", 0.70);
    assert_origin(&strict, id, 18, "source:external", 0.95);
    assert_origin(&strict, id, 20, "source:request", 1.0);
    let default = scan(root, None, "json");
    assert_eq!(locations(&default, id), [7, 8, 9, 12, 16, 18, 20, 21]);
    assert_eq!(locations(&default, "py/no-ssrf"), [14]);
    assert_origin(&default, "py/no-ssrf", 14, "source:request", 1.0);
    assert_eq!(
        locations(&default, "py/taint-ssrf"),
        locations(&strict, "py/taint-ssrf")
    );
}

#[test]
fn mutated_or_shadowed_configuration_stays_in_default() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for s in [
        "process.argv[2] = req.body.url;",
        "process.argv.splice(2, 1, req.body.url);",
        "const alias = process.argv; alias[2] = req.body.url;",
        "const process = request;",
    ] {
        write(
            root,
            "client.js",
            &format!("{s}\nfetch(process.argv[2]);\n"),
        );
        assert_eq!(
            locations(&scan(root, None, "json"), "js/no-ssrf"),
            [2],
            "{s}"
        );
    }
    for s in [
        "sys.argv[1] = request.form['file']",
        "sys.argv.insert(1, user)",
        "alias = sys.argv; alias[1] = user",
        "sys = user",
        "def load(sys): return sys.argv[1]",
    ] {
        write(
            root,
            "worker.py",
            &format!("import sys\n{s}\np = sys.argv[1]\nopen(p)\n"),
        );
        assert_eq!(
            locations(&scan(root, None, "json"), "py/no-path-traversal"),
            [4],
            "{s}"
        );
    }
}

#[test]
fn shell_sources_and_rust_file_operations_keep_actionable_locations() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "read.sh",
        r#"#!/bin/bash
cat "$1"
read filename
cat "$filename"
helper() { curl "$1"; }
helper "$input"
"#,
    );
    write(
        root,
        "lib.rs",
        r#"fn check(args: &ScanArgs, enabled: bool, request: &Request) {
    if enabled { validate(Path::new(&args.file)); }
    File::open(Path::new(&args.file));
    File::open(Path::new(&request.path));
    if let Some(args) = user() { validate(Path::new(&args.file)); }
    let args = user();
    validate(Path::new(&args.file));
}"#,
    );
    let default = scan(root, None, "json");
    assert_origin(&default, "bash/taint-path-traversal", 2, "source:cli", 0.45);
    assert_origin(
        &default,
        "bash/taint-path-traversal",
        4,
        "source:external",
        0.95,
    );
    assert_origin(&default, "bash/taint-ssrf", 5, "source:unknown", 0.70);
    assert_eq!(locations(&default, "rs/no-path-traversal"), [3, 4, 5, 7]);
    assert_origin(&default, "rs/no-path-traversal", 3, "source:cli", 0.45);
    assert_origin(&default, "rs/no-path-traversal", 4, "source:request", 1.0);
    assert_origin(&default, "rs/no-path-traversal", 7, "source:unknown", 0.70);
    let strict = scan(root, Some("scan:\n  profile: strict\n"), "json");
    assert_origin(&strict, "rs/no-path-traversal", 2, "source:cli", 0.45);
}

#[test]
fn review_only_helper_inputs_are_position_sensitive_across_calls() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "helpers.rs",
        r#"fn read_local(label: &str, file: &str) {
    File::open(Path::new(file));
    File::open(Path::new(label));
}
fn forward(value: &str) { read_local(input(), value); }
fn send(endpoint: &str) { reqwest::get(endpoint); }
fn run() {
    let local = "report.txt";
    forward(local);
    forward("next.txt");
    send("https://example.test");
}
pub fn external(file: &str) { File::open(Path::new(file)); }
fn shadow(file: &str) { let file = input(); File::open(Path::new(file)); }
fn more() { external("fixed"); shadow("also-fixed"); }
"#,
    );
    write(
        root,
        "helpers.py",
        r#"import requests
def _load(key: str, path: str):
    with open(f"data/{path}") as f: pass
    open(key)
def _forward(name):
    _load(user, name)
_forward("fixed")
def _endpoint(name):
    return "https://example.test/" + name
requests.get(_endpoint("status"))
def _maybe(url):
    requests.get(url)
_maybe("https://example.test")
_maybe(input())
def _change(path):
    if check(): path = input()
    open(path)
_change("safe")
def public(path): open(path)
public("file")
"#,
    );
    write(
        root,
        "helpers.ts",
        r#"function send(url: string, other: string) {
    fetch(url);
    fetch(other);
}
const next = (target: string) => send(target, request.query.url);
next("https://example.test");
next("https://other.test");
function report(name: string) { fs.readFileSync(`dir/${name}`); }
report("report.txt");
function mixed(path: string) { fs.readFileSync("dir/" + path); }
mixed("good");
mixed(input);
const base = () => "https://example.test";
fetch(base());
"#,
    );
    let default = scan(root, None, "json");
    let strict = scan(root, Some("scan:\n  profile: strict\n"), "json");
    for (rule, visible, all) in [
        ("rs/no-path-traversal", vec![3, 13, 14], vec![2, 3, 13, 14]),
        ("rs/no-ssrf", vec![], vec![6]),
        ("py/no-path-traversal", vec![4, 17, 19], vec![3, 4, 17, 19]),
        ("py/no-ssrf", vec![12], vec![10, 12]),
        ("js/no-path-traversal", vec![10], vec![8, 10]),
        ("js/no-ssrf", vec![3], vec![2, 3, 14]),
    ] {
        assert_eq!(locations(&strict, rule), all, "{rule} strict");
        assert_eq!(locations(&default, rule), visible, "{rule} default");
    }
    let requested = scan(root, Some("scan:\n  enable_rules: [js/no-ssrf]\n"), "json");
    assert_eq!(locations(&requested, "js/no-ssrf"), [2, 3, 14]);
}

#[test]
fn unresolved_or_escaped_helpers_never_establish_fixed_inputs() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "callbacks.js",
        r#"function unused(url) { fetch(url); }
function escaped(url) { fetch(url); }
escaped("https://example.test");
queue(escaped);
function spread(url) { fetch(url); }
spread(...args);
function changed(url) { url = input; fetch(url); }
changed("fixed");
function recurse(url) { fetch(url); recurse(url); }
recurse("literal");
export function publicRequest(url) { fetch(url); }
publicRequest("fixed");
function missing(url) { fetch(url); }
missing();
function renamed(url) { fetch(url); }
const api = {renamed};
renamed("fixed");
function conflicting(url) { fetch(url); }
function conflicting(url) { return url; }
conflicting("fixed");
function shadow(url) { { let url = input; fetch(url); } }
shadow("fixed");
"#,
    );
    write(
        dir.path(),
        "callbacks.py",
        r#"def _star(path): open(path)
_star(*paths)
def _kw(path): open(path)
_kw(path=user)
def _cycle(path): open(path); _cycle(path)
_cycle("known")
def _escape(path): open(path)
handlers = [_escape]
_escape("known")
@route
def _decorated(path): open(path)
_decorated("known")
def _shadow(path):
    for path in data: open(path)
_shadow("fixed")
"#,
    );
    let report = scan(dir.path(), None, "json");
    assert_eq!(
        locations(&report, "js/no-ssrf"),
        [1, 2, 5, 7, 9, 11, 13, 15, 18, 21]
    );
    assert_eq!(
        locations(&report, "py/no-path-traversal"),
        [1, 3, 5, 7, 11, 14]
    );
}

#[test]
fn cli_destination_requires_an_argv_selector_and_a_fixed_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let source = r#"const flags = process.argv.slice(2);
const option = (name, fallback) => {
    const i = flags.indexOf(name);
    return i >= 0 && flags[i + 1] ? flags[i + 1] : fallback;
};
const api = option("--api", "https://example.test");
fetch(api);
const base = option("--base", "https://example.test/").replace(/\/$/, '');
fetch(`${base}/status/${id}`);
fetch(`${base}${input}`);
fetch(option("--url", user.url));
fetch(option("--url", "not an origin"));
fetch(option(flagName, "https://example.test"));
"#;
    write(root, "cli.js", source);
    let default = scan(root, None, "json");
    assert_eq!(locations(&default, "js/no-ssrf"), [10, 11, 12, 13]);
    let strict = scan(root, Some("scan:\n  profile: strict\n"), "json");
    assert_eq!(locations(&strict, "js/no-ssrf"), [7, 9, 10, 11, 12, 13]);
    for variant in [
        source.replace("process.argv", "request.values"),
        source.replace(": fallback", ": request.url"),
        source.replace("flags[i + 1] :", "input :"),
        source.replace("const api", "flags.push(input);\nconst api"),
        format!("const process = request;\n{source}"),
    ] {
        write(root, "cli.js", &variant);
        assert_eq!(
            locations(&scan(root, None, "json"), "js/no-ssrf").len(),
            6,
            "{variant}"
        );
    }
}

#[test]
fn shell_helpers_preserve_unknown_width_and_independent_sources() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let source = r#"#!/bin/bash
inspect() {
    cat "$2"
    cp "$2" "$1"
    curl "$3"
    shift
    cat "$2"
}
inspect "$input" report.txt "https://example.test"
"#;
    write(root, "cli.sh", source);
    let default = scan(root, None, "json");
    assert_eq!(locations(&default, "bash/taint-path-traversal"), [4, 7]);
    assert_eq!(locations(&default, "bash/taint-ssrf"), Vec::<u64>::new());
    let strict = scan(root, Some("scan:\n  profile: strict\n"), "json");
    assert_eq!(locations(&strict, "bash/taint-path-traversal"), [3, 4, 7]);
    assert_eq!(locations(&strict, "bash/taint-ssrf"), [5]);
    for first in [r#""$@""#, "$input", "*.txt", r#""${args[@]}""#] {
        write(root, "cli.sh", &source.replace(r#""$input""#, first));
        let report = scan(root, None, "json");
        assert_eq!(
            locations(&report, "bash/taint-path-traversal"),
            [3, 4, 7],
            "{first}"
        );
        assert_eq!(locations(&report, "bash/taint-ssrf"), [5], "{first}");
    }
}

#[test]
fn mirrored_eval_keeps_locations_and_baselines_are_path_specific() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let source = "eval(code);\neval(next);\n";
    write(root, "one/app.js", source);
    let baseline = Command::new(env!("CARGO_BIN_EXE_foxguard"))
        .current_dir(root)
        .args([
            "baseline",
            "--config",
            "/dev/null",
            "--output",
            "base.json",
            ".",
        ])
        .output()
        .unwrap();
    assert!(baseline.status.success());
    write(root, "two/app.js", source);
    let rows = |cfg| {
        let report = scan(root, cfg, "json");
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["rule_id"] == "js/no-eval")
            .cloned()
            .collect::<Vec<_>>()
    };
    let grouped = rows(None);
    assert_eq!(grouped.len(), 2);
    for hit in grouped {
        assert!(hit["file"].as_str().unwrap().ends_with("one/app.js"));
        assert!(hit["tags"].as_array().unwrap().iter().any(|t| t
            .as_str()
            .is_some_and(|s| s.starts_with("mirror:") && s.ends_with("two/app.js"))));
    }
    let new = rows(Some("scan:\n  baseline: base.json\n"));
    assert_eq!(new.len(), 2);
    assert!(new
        .iter()
        .all(|f| f["file"].as_str().unwrap().ends_with("two/app.js")));
    assert_eq!(rows(Some("scan:\n  profile: strict\n")).len(), 4);
    write(root, "three/other.js", source);
    write(
        root,
        "four/app.js",
        &format!("{source}// different program\n"),
    );
    assert_eq!(rows(None).len(), 6);
    let full = Command::new(env!("CARGO_BIN_EXE_foxguard"))
        .current_dir(root)
        .args([
            "baseline",
            "--config",
            "/dev/null",
            "--output",
            "full.json",
            ".",
        ])
        .output()
        .unwrap();
    assert!(full.status.success());
    assert!(rows(Some("scan:\n  baseline: full.json\n")).is_empty());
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
