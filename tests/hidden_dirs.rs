// Issue #667: `foxguard .` and `foxguard diff` must scan hidden directories
// such as `.github/` and say what they prune.

use std::path::Path;
use std::process::Command;

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args(["-c", "user.email=t@t", "-c", "user.name=t"])
        .args(args)
        .current_dir(dir)
        .status()
        .expect("run git");
    assert!(status.success(), "git {args:?} failed");
}

fn foxguard(dir: &Path, args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_foxguard"))
        .args(["--config", "/dev/null"])
        .args(args)
        .args(["-f", "json"])
        .current_dir(dir)
        .output()
        .expect("run foxguard");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn paths(report: &str) -> Vec<String> {
    let report: serde_json::Value = serde_json::from_str(report).expect("json report");
    report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .map(|f| f["file"].as_str().unwrap_or_default().to_string())
        .collect()
}

#[test]
fn scan_and_diff_cover_hidden_github_dir() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path();
    git(dir, &["init", "-q", "."]);
    std::fs::write(dir.join("README.md"), "x\n").unwrap();
    git(dir, &["add", "."]);
    git(dir, &["commit", "-qm", "init"]);

    let code = "def f(x):\n    eval(x)\n";
    std::fs::create_dir_all(dir.join(".github/scripts")).unwrap();
    std::fs::create_dir_all(dir.join("scripts")).unwrap();
    std::fs::write(dir.join(".github/scripts/bot.py"), code).unwrap();
    std::fs::write(dir.join("scripts/tool.py"), code).unwrap();
    git(dir, &["add", "."]);
    git(dir, &["commit", "-qm", "add"]);

    let scan = paths(&foxguard(dir, &["."]));
    assert!(
        scan.iter().any(|p| p.ends_with(".github/scripts/bot.py")),
        "{scan:?}"
    );
    assert!(
        scan.iter().any(|p| p.ends_with("scripts/tool.py")),
        "{scan:?}"
    );
    assert!(!scan.iter().any(|p| p.contains(".git/")), "{scan:?}");

    let diff = paths(&foxguard(dir, &["diff", "HEAD~1", "."]));
    assert!(
        diff.iter().any(|p| p.ends_with(".github/scripts/bot.py")),
        "{diff:?}"
    );
    assert!(
        diff.iter().any(|p| p.ends_with("scripts/tool.py")),
        "{diff:?}"
    );
}
