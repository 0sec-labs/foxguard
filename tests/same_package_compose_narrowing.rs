//! Many files in one namespace/package/directory (issue #666): the multi-hop
//! compose loops only treat a sibling as a dependency when the file references
//! one of its names, so cross-file chains must still be found.
//!
//! Files are generated in groups of three, `Entry{g}` -> `Mid{g}` -> `Sink{g}`,
//! all in one directory. Even groups pass request data into the chain (the
//! taint finding must be reported in the entry file); odd groups pass a
//! constant (must stay silent). Every group's files are unrelated by name to
//! every other group's files.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

struct Lang {
    name: &'static str,
    rule: &'static str,
    /// (file name, body) for entry, mid, sink of group `g`.
    files: fn(usize, bool) -> [(String, String); 3],
}

fn ruby(g: usize, tainted: bool) -> [(String, String); 3] {
    let src = if tainted { "params[:cmd]" } else { "\"ls\"" };
    [
        (
            format!("entry{g}.rb"),
            format!(
                "class Entry{g}\n  def run\n    cmd = {src}\n    forward{g}(cmd)\n  end\nend\n"
            ),
        ),
        (
            format!("mid{g}.rb"),
            format!("class Mid{g}\n  def forward{g}(term)\n    run_cmd{g}(term)\n  end\nend\n"),
        ),
        (
            format!("sink{g}.rb"),
            format!("class Sink{g}\n  def run_cmd{g}(arg)\n    system(arg)\n  end\nend\n"),
        ),
    ]
}

fn php(g: usize, tainted: bool) -> [(String, String); 3] {
    let src = if tainted { "$_GET['cmd']" } else { "'ls'" };
    [
        (
            format!("entry{g}.php"),
            format!(
                "<?php\nfunction search{g}() {{\n    $cmd = {src};\n    forward{g}($cmd);\n}}\n"
            ),
        ),
        (
            format!("mid{g}.php"),
            format!("<?php\nfunction forward{g}($term) {{\n    run_cmd{g}($term);\n}}\n"),
        ),
        (
            format!("sink{g}.php"),
            format!("<?php\nfunction run_cmd{g}($arg) {{\n    system($arg);\n}}\n"),
        ),
    ]
}

fn csharp(g: usize, tainted: bool) -> [(String, String); 3] {
    let src = if tainted {
        "Request.QueryString[\"name\"]"
    } else {
        "\"bob\""
    };
    [
        (format!("entry{g}.cs"), format!("using System.Web;\nclass Entry{g} {{\n    public void Search() {{\n        string name = {src};\n        Mid{g}.Forward{g}(name);\n    }}\n}}\n")),
        (format!("mid{g}.cs"), format!("class Mid{g} {{\n    public static void Forward{g}(string term) {{\n        Sink{g}.RunQuery{g}(term);\n    }}\n}}\n")),
        (format!("sink{g}.cs"), format!("using System.Data.SqlClient;\nclass Sink{g} {{\n    public static void RunQuery{g}(string term) {{\n        string sql = \"SELECT * FROM users WHERE name = '\" + term + \"'\";\n        var cmd = new SqlCommand(sql);\n        cmd.ExecuteReader();\n    }}\n}}\n")),
    ]
}

fn kotlin(g: usize, tainted: bool) -> [(String, String); 3] {
    let src = if tainted {
        "call.receiveText()"
    } else {
        "\"bob\""
    };
    [
        (format!("entry{g}.kt"), format!("fun handle{g}() {{\n    val body = {src}\n    forward{g}(body)\n}}\n")),
        (format!("mid{g}.kt"), format!("fun forward{g}(term: String) {{\n    runQuery{g}(term)\n}}\n")),
        (format!("sink{g}.kt"), format!("fun runQuery{g}(term: String) {{\n    db.executeQuery(\"SELECT * FROM users WHERE name = '\" + term + \"'\")\n}}\n")),
    ]
}

fn write_tree(dir: &Path, lang: &Lang, groups: usize) {
    for g in 0..groups {
        for (name, body) in (lang.files)(g, g % 2 == 0) {
            std::fs::write(dir.join(name), body).unwrap();
        }
    }
}

/// Entry files (as `entry{g}`) that carry a cross-file taint finding.
fn entries_with_taint(dir: &Path, rule: &str) -> BTreeSet<usize> {
    let out = Command::new(env!("CARGO_BIN_EXE_foxguard"))
        .args(["--config", "/dev/null", "-f", "json", "--file-timeout", "0"])
        .arg(dir)
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"].as_str() == Some(rule))
        .filter_map(|f| {
            let file = f["file"].as_str()?.rsplit('/').next()?.to_string();
            let stem = file.split('.').next()?.to_ascii_lowercase();
            stem.strip_prefix("entry")?.parse().ok()
        })
        .collect()
}

fn check(lang: Lang) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("ns");
    std::fs::create_dir(&dir).unwrap();
    let groups = 40; // 120 files in one directory
    write_tree(&dir, &lang, groups);
    let hits = entries_with_taint(&dir, lang.rule);
    let expected: BTreeSet<usize> = (0..groups).step_by(2).collect();
    assert_eq!(
        hits, expected,
        "{}: name-referenced chains must be found, constant groups must stay silent",
        lang.name
    );
}

#[test]
fn ruby_chain_found_among_many_same_directory_files() {
    check(Lang {
        name: "ruby",
        rule: "rb/taint-command-injection",
        files: ruby,
    });
}

#[test]
fn php_chain_found_among_many_same_directory_files() {
    check(Lang {
        name: "php",
        rule: "php/taint-command-injection",
        files: php,
    });
}

#[test]
fn csharp_chain_found_among_many_same_namespace_files() {
    check(Lang {
        name: "csharp",
        rule: "csharp/taint-sql-injection",
        files: csharp,
    });
}

#[test]
fn kotlin_chain_found_among_many_same_package_files() {
    check(Lang {
        name: "kotlin",
        rule: "kt/taint-sql-injection",
        files: kotlin,
    });
}
