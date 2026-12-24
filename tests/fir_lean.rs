use foxguard::fir::{lean_input, lower_c, verify_lean, Predicate, ProofStatus, Term};
use serde_json::Value;
use std::io::Write;
use std::process::{Command, Output, Stdio};

const GUARDED: &str = "int f(int i){int a[4]={0}; if(i<0 || i>=4)return 0; return a[i];}";
const ONE_PAST: &str = "int f(void){int a[4]={0}; int *p=a+4; return *p;}";

fn run(flags: &[&str], src: &str, hide_lean: bool) -> Output {
    let empty = tempfile::tempdir().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_foxguard"));
    if hide_lean {
        command.env("PATH", empty.path());
    }
    let mut child = command
        .arg("fir")
        .args(flags)
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(src.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn missing_compiler_fails_closed_but_plain_prove_is_independent() {
    let missing = run(&["--prove", "--lean"], GUARDED, true);
    assert_eq!(missing.status.code(), Some(2));
    assert!(missing.stdout.is_empty());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("cannot run Lean 4"));
    let plain = run(&["--prove"], GUARDED, true);
    assert!(plain.status.success());
    assert!(serde_json::from_slice::<Value>(&plain.stdout)
        .unwrap()
        .get("lean")
        .is_none());
    let invalid = run(&["--lean"], "", true);
    assert_eq!(invalid.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("--prove"));
}

#[test]
fn no_eligible_goals_do_not_claim_verification() {
    for src in [
        "int f(int x){return x;}",
        "int f(int i){int a[4]={0};return a[i];}",
    ] {
        let output = run(&["--prove", "--lean"], src, true);
        assert_eq!(output.status.code(), Some(1));
        let json: Value = serde_json::from_slice(&output.stdout).unwrap();
        let lean = &json["lean"];
        assert!(lean["verified"].as_array().unwrap().is_empty());
        assert!(lean["version"].is_null() && lean["certificate"].is_null());
        assert_eq!(lean["unknown"], json["counts"]["unknown"]);
        assert!(lean["unsupported"].as_u64().unwrap() > 0);
    }
}

fn checked(src: &str, code: i32) -> Value {
    let out = run(&["--prove", "--lean"], src, false);
    assert_eq!(
        out.status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
#[ignore = "requires Lean 4 on PATH"]
fn independently_replay_guard_and_distinguish_one_past_read() {
    let json = checked(GUARDED, 0);
    assert!(json["lean"]["version"].as_str().unwrap().starts_with("4."));
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("Replay.lean"),
        json["lean"]["certificate"].as_str().unwrap(),
    )
    .unwrap();
    let replay = Command::new("lean")
        .current_dir(dir.path())
        .args(["-DwarningAsError=true", "Replay.lean"])
        .output()
        .unwrap();
    assert!(
        replay.status.success(),
        "{}",
        String::from_utf8_lossy(&replay.stdout)
    );

    let bad = checked(ONE_PAST, 1);
    let verified = bad["lean"]["verified"].as_array().unwrap();
    let results: Vec<_> = verified
        .iter()
        .map(|v| {
            let o = &bad["obligations"][v["obligation"].as_u64().unwrap() as usize];
            (
                o["predicate"]["allowOnePast"].as_bool().unwrap(),
                o["status"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(results, [(true, "proven"), (false, "violated")]);
    assert_ne!(verified[0]["theorem"], verified[1]["theorem"]);
}

#[test]
#[ignore = "requires Lean 4 on PATH"]
fn checks_relational_bounds_allocation_sizes_and_counts_unknowns() {
    let source="int f(int n,int i){if(n<1 || n>100)return 0;int *p=calloc(n,4);if(!p)return 0;int x=0;if(i>=0 && i<n)x=p[i];free(p);return x;}
        void g(void){int n=0;int *q=malloc(n);free(q);}
        int h(int i){int a[4]={0};return a[i];}";
    let json = checked(source, 1);
    let verified = json["lean"]["verified"].as_array().unwrap();
    let matched = |kind: &str, status: &str| {
        verified.iter().any(|v| {
            let o = &json["obligations"][v["obligation"].as_u64().unwrap() as usize];
            o["predicate"]["kind"] == kind && o["status"] == status
        })
    };
    assert!(matched("inBounds", "proven"));
    assert!(matched("allocationSize", "proven"));
    assert!(matched("allocationSize", "violated"));
    assert!(!matched("inBounds", "unknown"));
    assert!(json["lean"]["unknown"].as_u64().unwrap() > 0);
    assert_eq!(json["lean"]["unknown"], json["counts"]["unknown"]);
}

#[test]
#[ignore = "requires Lean 4 on PATH"]
fn rejects_unsupported_affine_images_even_when_the_final_bounds_hold() {
    let module =
        lower_c("int f(int i){int a[4]={0};if(i<0 || i>=4)return 0;return a[3-i];}").unwrap();
    let mut report = lean_input(&module).unwrap();
    assert!(!verify_lean(&report).unwrap().verified.is_empty());
    let read = report
        .report
        .obligations
        .iter_mut()
        .find_map(|o| match &mut o.predicate {
            Predicate::InBounds {
                offset: Term::Affine { bias, .. },
                allow_one_past: false,
                ..
            } => Some(bias),
            _ => None,
        })
        .unwrap();
    *read += 1;
    // [0,3] still implies a valid read, but 4-i is not confined to [0,3].
    assert!(verify_lean(&report)
        .unwrap_err()
        .to_string()
        .contains("decide"));
}

#[test]
#[ignore = "requires Lean 4 on PATH"]
fn rejects_consistent_but_unjustified_operands_and_missing_claims() {
    let module = lower_c(GUARDED).unwrap();
    let mut input = lean_input(&module).unwrap();
    let pos = input
        .report
        .obligations
        .iter()
        .position(|o| {
            matches!(
                o.predicate,
                Predicate::InBounds {
                    allow_one_past: false,
                    ..
                }
            )
        })
        .unwrap();
    // The arithmetic theorem 0 <= 0 < 4 holds, but this read uses i.
    if let Predicate::InBounds {
        offset,
        offset_minus_length_max,
        length_minus_offset_max,
        ..
    } = &mut input.report.obligations[pos].predicate
    {
        *offset = Term::Constant { value: 0 };
        *offset_minus_length_max = Some(-4);
        *length_minus_offset_max = Some(4);
    }
    let msg = verify_lean(&input).unwrap_err().to_string();
    assert!(msg.contains("operand does not justify"), "{msg}");
    input.report.obligations.remove(pos);
    let msg = verify_lean(&input).unwrap_err().to_string();
    assert!(msg.contains("missing bound"), "{msg}");
}

#[test]
#[ignore = "requires Lean 4 on PATH"]
fn validates_both_incoming_edges_and_a_loop_back_edge() {
    let result = checked(
        "int f(int c){int a[5]={0};int i;if(c)i=0;else i=1;while(i<5){a[i]=i;i++;}return a[4];}",
        0,
    );
    assert!(!result["lean"]["verified"].as_array().unwrap().is_empty());
}

#[test]
#[ignore = "requires Lean 4 on PATH"]
fn rejects_false_claims_in_both_directions_and_inconsistent_premises() {
    for (src, forged) in [
        (ONE_PAST, ProofStatus::Proven),
        (GUARDED, ProofStatus::Violated),
    ] {
        let module = lower_c(src).unwrap();
        let mut report = lean_input(&module).unwrap();
        let read = report
            .report
            .obligations
            .iter_mut()
            .find(|o| {
                matches!(
                    o.predicate,
                    Predicate::InBounds {
                        allow_one_past: false,
                        ..
                    }
                )
            })
            .unwrap();
        assert_ne!(read.status, forged);
        read.status = forged;
        let error = verify_lean(&report).unwrap_err();
        assert!(error.to_string().contains("decide"), "{error}");
    }
    let module = lower_c(GUARDED).unwrap();
    let mut report = lean_input(&module).unwrap();
    // Keep the safe verdict and all the original difference constraints,
    // but make it impossible for an index to satisfy the premises.
    for goal in &mut report.report.obligations {
        if let Predicate::InBounds { offset, .. } = &mut goal.predicate {
            *offset = Term::Constant { value: 10 };
        }
    }
    let error = verify_lean(&report).unwrap_err();
    assert!(error.to_string().contains("decide"), "{error}");
}
