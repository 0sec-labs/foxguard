// Integration tests for `foxguard diff --staged` and
// `foxguard diff --changed-files-from <FILE|->`.
#![cfg(unix)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

fn git(repo: &Path, args: &[&str]) {
    let output = Command::new("git")
        .args(["-c", "user.name=T", "-c", "user.email=t@example.test"])
        .args(args)
        .current_dir(repo)
        .output()
        .expect("run git");
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

const EVAL: &str = "const x = process.argv[2];\neval(x);\n";

/// Base commit: a.js already has an eval finding, b.js is clean.
/// Worktree: a.js gets lines added above its old finding, b.js gains a finding.
fn setup() -> TempDir {
    let repo = TempDir::new().expect("temp repo");
    let p = repo.path();
    git(p, &["init", "-b", "main"]);
    fs::write(p.join("a.js"), EVAL).unwrap();
    fs::write(p.join("b.js"), "console.log('ok');\n").unwrap();
    git(p, &["add", "."]);
    git(p, &["commit", "-m", "base"]);
    fs::write(p.join("a.js"), format!("// moved\n// down\n{EVAL}")).unwrap();
    fs::write(p.join("b.js"), EVAL).unwrap();
    repo
}

fn diff(repo: &Path, extra: &[&str], stdin: Option<&[u8]>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_foxguard"))
        .args(["--config", "/dev/null", "diff", "HEAD", ".", "-f", "json"])
        .args(extra)
        .current_dir(repo)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn foxguard");
    {
        let mut pipe = child.stdin.take().unwrap();
        if let Some(bytes) = stdin {
            pipe.write_all(bytes).unwrap();
        }
    }
    child.wait_with_output().expect("wait")
}

fn new_files(output: &Output) -> Vec<String> {
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "json: {e}\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    let mut files: Vec<String> = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .map(|f| {
            f["file"]
                .as_str()
                .unwrap()
                .rsplit('/')
                .next()
                .unwrap()
                .to_string()
        })
        .collect();
    files.sort();
    files.dedup();
    files
}

fn all_text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn diff_honors_profile_and_command_line_precedence() {
    let repo = setup();
    fs::write(
        repo.path().join("lib.rs"),
        "fn read(p: *const u8) -> u8 { unsafe { *p } }\n",
    )
    .unwrap();
    git(repo.path(), &["add", "lib.rs"]);
    let default = diff(repo.path(), &["--staged"], None);
    assert_eq!(default.status.code(), Some(0), "{}", all_text(&default));
    assert!(new_files(&default).is_empty());
    fs::write(
        repo.path().join("profile.yml"),
        "scan:\n  profile: strict\n",
    )
    .unwrap();
    let strict = diff(repo.path(), &["--staged", "--config", "profile.yml"], None);
    assert_eq!(strict.status.code(), Some(1), "{}", all_text(&strict));
    assert_eq!(new_files(&strict), ["lib.rs"]);
    let overridden = diff(
        repo.path(),
        &[
            "--staged",
            "--config",
            "profile.yml",
            "--profile",
            "default",
        ],
        None,
    );
    assert_eq!(
        overridden.status.code(),
        Some(0),
        "{}",
        all_text(&overridden)
    );
    assert!(new_files(&overridden).is_empty());
}

#[test]
fn list_from_file_reports_only_new_findings_in_listed_files() {
    let repo = setup();
    fs::write(repo.path().join("list.txt"), "a.js\nb.js\n").unwrap();
    let out = diff(repo.path(), &["--changed-files-from", "list.txt"], None);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(new_files(&out), ["b.js"]);
}

#[test]
fn list_with_only_pre_existing_finding_is_clean() {
    let repo = setup();
    let out = diff(repo.path(), &["--changed-files-from", "-"], Some(b"a.js\n"));
    assert_eq!(out.status.code(), Some(0), "{}", all_text(&out));
    assert!(new_files(&out).is_empty());
}

#[test]
fn list_from_stdin_accepts_nul_separated_paths() {
    let repo = setup();
    let out = diff(
        repo.path(),
        &["--changed-files-from", "-"],
        Some(b"a.js\0b.js\0"),
    );
    assert_eq!(new_files(&out), ["b.js"]);
}

#[test]
fn empty_list_yields_no_findings_without_full_scan() {
    let repo = setup();
    let out = diff(repo.path(), &["--changed-files-from", "-"], Some(b""));
    assert_eq!(out.status.code(), Some(0), "{}", all_text(&out));
    assert!(new_files(&out).is_empty());
}

#[test]
fn missing_traversal_and_absolute_outside_entries_are_skipped_and_reported() {
    let repo = setup();
    let outside = TempDir::new().unwrap();
    fs::write(outside.path().join("evil.js"), EVAL).unwrap();
    // A sibling of the repo reachable through `..`.
    let sibling = outside.path().join("sibling.js");
    fs::write(&sibling, EVAL).unwrap();
    let list = format!(
        "gone.js\n../outside.js\nsub/../b.js\n{}\nb.js\n",
        outside.path().join("evil.js").display()
    );
    let out = diff(
        repo.path(),
        &["--changed-files-from", "-"],
        Some(list.as_bytes()),
    );
    let text = all_text(&out);
    assert_eq!(new_files(&out), ["b.js"], "{text}");
    assert!(text.contains("does not exist: 'gone.js'"), "{text}");
    assert!(text.contains("'..' traversal: '../outside.js'"), "{text}");
    assert!(text.contains("'..' traversal: 'sub/../b.js'"), "{text}");
    assert!(text.contains("outside the scan root"), "{text}");
}

#[test]
fn symlink_escaping_the_root_is_not_followed() {
    let repo = setup();
    let outside = TempDir::new().unwrap();
    fs::write(outside.path().join("evil.js"), EVAL).unwrap();
    symlink(outside.path().join("evil.js"), repo.path().join("link.js")).unwrap();
    symlink(outside.path(), repo.path().join("linkdir")).unwrap();
    let out = diff(
        repo.path(),
        &["--changed-files-from", "-"],
        Some(b"link.js\nlinkdir/evil.js\nb.js\n"),
    );
    let text = all_text(&out);
    assert_eq!(new_files(&out), ["b.js"], "{text}");
    assert!(text.contains("outside the scan root: 'link.js'"), "{text}");
    assert!(
        text.contains("outside the scan root: 'linkdir/evil.js'"),
        "{text}"
    );
}

#[test]
fn staged_limits_diff_to_the_index_files() {
    let repo = setup();
    let p = repo.path();
    git(p, &["add", "b.js"]); // a.js stays unstaged (but is modified)
    fs::write(p.join("c.js"), EVAL).unwrap(); // untracked, never staged
    let out = diff(p, &["--staged"], None);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(new_files(&out), ["b.js"]);
}

#[test]
fn staged_with_nothing_staged_is_clean() {
    let repo = setup();
    let out = diff(repo.path(), &["--staged"], None);
    assert_eq!(out.status.code(), Some(0), "{}", all_text(&out));
}

#[test]
fn staged_conflicts_with_changed_files_from() {
    let repo = setup();
    let out = diff(
        repo.path(),
        &["--staged", "--changed-files-from", "-"],
        Some(b"b.js\n"),
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot be used with"));
}

#[test]
fn target_is_the_base_for_listed_files() {
    // Once b.js is committed, diffing against HEAD finds nothing new in it.
    let repo = setup();
    let p = repo.path();
    git(p, &["add", "."]);
    git(p, &["commit", "-m", "tip"]);
    let out = diff(p, &["--changed-files-from", "-"], Some(b"b.js\n"));
    assert_eq!(out.status.code(), Some(0), "{}", all_text(&out));
}
