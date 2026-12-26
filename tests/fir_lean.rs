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
    for src in ["void f(void){}", "int f(void){return 1;}"] {
        let output = run(&["--prove", "--lean"], src, true);
        assert_eq!(output.status.code(), Some(1));
        let json: Value = serde_json::from_slice(&output.stdout).unwrap();
        let lean = &json["lean"];
        assert!(lean["verified"].as_array().unwrap().is_empty());
        assert!(lean["version"].is_null() && lean["certificate"].is_null());
        assert_eq!(lean["unknown"], json["counts"]["unknown"]);
        assert!(lean["memory"].as_array().unwrap().is_empty());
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
fn proves_memory_without_arithmetic_and_checks_competing_loans() {
    let shared = checked("int f(int x){int *p=&x;int *q=p;return *p+*q;}", 0);
    assert!(memory_claim(&shared, "compatibleBorrow", "proven"));
    let conflict = checked("int f(int x){int *p=&x;x=2;return *p;}", 1);
    assert!(memory_claim(&conflict, "compatibleBorrow", "violated"));
    let plain = checked("int f(int x){return x;}", 0);
    assert!(plain["lean"]["verified"].as_array().unwrap().is_empty());
    assert!(memory_claim(&plain, "initialized", "proven"));
}

fn memory_claim(json: &Value, kind: &str, status: &str) -> bool {
    json["lean"]["memory"].as_array().unwrap().iter().any(|id| {
        let g = &json["obligations"][id.as_u64().unwrap() as usize];
        g["predicate"]["kind"] == kind && g["status"] == status
    })
}

#[test]
#[ignore = "requires Lean 4 on PATH"]
fn checks_concrete_cells_and_pointer_identity() {
    let invalid = checked("int d(void){int a[2];int b[2];return a-b;} int n(void){int *p=0;return *p;} int u(void){int x;return x;}", 1);
    for kind in ["sameObject", "nonNull", "initialized"] {
        assert!(memory_claim(&invalid, kind, "violated"), "{kind}");
    }
    let distinct = checked(
        "void f(void){int a[2]={0};int *p=a;int *q=a+1;*p=1;*q=2;}",
        0,
    );
    assert!(memory_claim(&distinct, "compatibleBorrow", "proven"));
}

#[test]
#[ignore = "requires Lean 4 on PATH"]
fn observes_expired_slots_escapes_and_invalid_releases() {
    let stale = checked("int f(void){int *p;{int x=1;p=&x;}return *p;}", 1);
    assert!(memory_claim(&stale, "live", "violated"));
    let escapes = checked("int *f(int x){return &x;} void g(int x){free(&x);}", 1);
    assert!(memory_claim(&escapes, "outlivesReturn", "violated"));
    assert!(memory_claim(&escapes, "validRelease", "violated"));
    let interior = checked("void f(void){int *p=malloc(8);if(!p)return;free(p+1);}", 1);
    assert!(memory_claim(&interior, "validRelease", "violated"));
    let freed = checked(
        "void f(void){int *p=malloc(4);if(!p)return;int *q=p;free(p);free(q);}",
        1,
    );
    assert!(memory_claim(&freed, "live", "violated"));
    assert!(memory_claim(&freed, "validRelease", "violated"));
}

#[test]
#[ignore = "requires Lean 4 on PATH"]
fn tracks_successful_allocations_through_loss_transfer_and_resize() {
    let debt = checked(
        "void f(void){int *p=malloc(4);} int *g(void){return malloc(4);}",
        1,
    );
    assert!(memory_claim(&debt, "releasedOrTransferred", "violated"));
    assert!(memory_claim(&debt, "releasedOrTransferred", "proven"));
    assert!(memory_claim(&debt, "outlivesReturn", "proven"));
    let handoff = checked(
        "int *make(void){return malloc(4);} void f(void){int *p=make();free(p);}",
        0,
    );
    assert!(handoff["lean"]["memory"]
        .as_array()
        .unwrap()
        .iter()
        .any(|id| {
            let g = &handoff["obligations"][id.as_u64().unwrap() as usize];
            g["function"] == "f"
                && g["predicate"]["kind"] == "releasedOrTransferred"
                && g["status"] == "proven"
        }));
    let resize = checked("void f(void){int *p=malloc(4);if(!p)return;int *q=realloc(p,8);if(!q){free(p);return;}free(q);}", 0);
    assert!(memory_claim(&resize, "validRelease", "proven"));
    assert!(memory_claim(&resize, "releasedOrTransferred", "proven"));
}

#[test]
#[ignore = "requires Lean 4 on PATH"]
fn rejects_forged_liveness_before_the_dereference_and_false_cleanup() {
    for (src, kind) in [
        (
            "int f(void){int *p=malloc(4);if(!p)return 0;free(p);return *p;}",
            "live",
        ),
        ("void f(void){int *p=malloc(4);}", "releasedOrTransferred"),
        ("int f(int x){int *p=&x;x=2;return *p;}", "compatibleBorrow"),
    ] {
        let module = lower_c(src).unwrap();
        let mut input = lean_input(&module).unwrap();
        let g = input
            .report
            .obligations
            .iter_mut()
            .find(|g| {
                g.status == ProofStatus::Violated
                    && serde_json::to_value(&g.predicate).unwrap()["kind"] == kind
            })
            .unwrap();
        g.status = ProofStatus::Proven;
        let error = verify_lean(&input).unwrap_err().to_string();
        assert!(error.contains("unsolved goals"), "{kind}: {error}");
    }
}

#[test]
#[ignore = "requires Lean 4 on PATH"]
fn projects_each_actual_argument_and_nested_writes() {
    let source = "void set(int *p){*p=7;} void forward(int *p){set(p);} int f(void){int x;forward(&x);return x;}";
    let json = checked(source, 1);
    assert_eq!(json["lean"]["summaries"], serde_json::json!([0, 1]));
    assert!(json["lean"]["memory"].as_array().unwrap().iter().any(|id| {
        let g = &json["obligations"][id.as_u64().unwrap() as usize];
        g["function"] == "f" && g["predicate"]["kind"] == "initialized" && g["status"] == "proven"
    }));
    let shared = checked(
        "int sum(int *p,int *q){return *p+*q;} int f(void){int x=4;return sum(&x,&x);}",
        1,
    );
    assert!(memory_claim(&shared, "compatibleArguments", "proven"));
    let caller_bounds = shared["lean"]["verified"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|id| {
            let g = &shared["obligations"][id["obligation"].as_u64().unwrap() as usize];
            g["function"] == "f" && g["predicate"]["kind"] == "inBounds"
        })
        .count();
    assert_eq!(caller_bounds, 2);
}

#[test]
#[ignore = "requires Lean 4 on PATH"]
fn checks_relative_offsets_returned_aliases_and_transitive_release() {
    let symbolic = checked("int read(int *p,int i){return p[i];} int f(int i){int a[3]={1,2,3};if(i<0||i>=2)return 0;return read(a+1,i);}", 1);
    assert!(symbolic["lean"]["verified"]
        .as_array()
        .unwrap()
        .iter()
        .any(|id| {
            let g = &symbolic["obligations"][id["obligation"].as_u64().unwrap() as usize];
            g["function"] == "f"
                && g["predicate"]["kind"] == "inBounds"
                && g["predicate"]["offset"]["bias"] == 1
                && g["status"] == "proven"
        }));
    let offset = checked(
        "int read(int *p,int i){return p[i];} int f(void){int a[3]={0};return read(a+1,2);}",
        1,
    );
    assert!(offset["lean"]["verified"]
        .as_array()
        .unwrap()
        .iter()
        .any(|id| {
            let g = &offset["obligations"][id["obligation"].as_u64().unwrap() as usize];
            g["function"] == "f"
                && g["predicate"]["kind"] == "inBounds"
                && g["status"] == "violated"
        }));
    let alias = checked(
        "int *next(int *p){return p+1;} int f(void){int a[2]={0};int *q=next(a);return *q;}",
        1,
    );
    assert!(memory_claim(&alias, "initialized", "proven"));
    let drop = checked("void drop(int *p){if(p)free(p);} void consume(int *p){drop(p);} void f(void){int *p=malloc(4);consume(p);}", 1);
    assert!(memory_claim(&drop, "validRelease", "proven"));
    assert!(memory_claim(&drop, "releasedOrTransferred", "proven"));
}

#[test]
#[ignore = "requires Lean 4 on PATH"]
fn checks_resize_copy_failure_and_summary_only_calls() {
    let grow = checked("int *grow(int *p,int n){return realloc(p,n*4);} void f(void){int *p=calloc(2,4);if(!p)return;int *q=grow(p,4);if(!q){int x=p[1];free(p);return;}int y=q[1];free(q);}", 1);
    assert!(memory_claim(&grow, "validRelease", "proven"));
    assert_eq!(grow["counts"]["violated"], 0);
    let plain = checked("void noop(void){} void f(void){noop();}", 0);
    assert_eq!(plain["obligations"], serde_json::json!([]));
    assert_eq!(plain["lean"]["summaries"], serde_json::json!([0]));
    assert!(plain["lean"]["version"].is_string());
}

#[test]
#[ignore = "requires Lean 4 on PATH"]
fn checks_rebased_release_and_disjoint_argument_cells() {
    let release = checked(
        "void drop(int *p){free(p-1);} void f(void){int *p=malloc(8);if(!p)return;drop(p+1);}",
        1,
    );
    assert!(release["lean"]["memory"]
        .as_array()
        .unwrap()
        .iter()
        .any(|id| {
            let g = &release["obligations"][id.as_u64().unwrap() as usize];
            g["function"] == "f"
                && g["predicate"]["kind"] == "validRelease"
                && g["predicate"]["offset"]["value"] == 0
                && g["status"] == "proven"
        }));
    let copy = checked(
        "void copy(int *p,int *q){*p=*q;} int f(void){int x[2]={2};copy(x+1,x);return x[1];}",
        1,
    );
    assert_eq!(copy["counts"]["violated"], 0);
    let guarded = checked(
        "int get(int *p){if(!p)return 0;return *p;} int f(void){return get(0);}",
        1,
    );
    assert_eq!(guarded["counts"]["violated"], 0);
}

// Re-elaborate the same generated proof against an altered contract. The
// original FIR, block invariants and arithmetic theorems are unchanged.
fn reject_summaries(source: &str, mutations: &[fn(&mut Value)]) {
    let module = lower_c(source).unwrap();
    let input = lean_input(&module).unwrap();
    let certificate = verify_lean(&input).unwrap().certificate.unwrap();
    let encode = |text: &str| serde_json::to_string(text).unwrap();
    let raw = serde_json::to_string(&input).unwrap();
    let dir = tempfile::tempdir().unwrap();
    for mutate in mutations {
        let mut forged: Value = serde_json::from_str(&raw).unwrap();
        mutate(&mut forged["summaries"][0]);
        let attack = certificate.replace(&encode(&raw), &encode(&forged.to_string()));
        std::fs::write(dir.path().join("Forgery.lean"), attack).unwrap();
        let out = Command::new("lean")
            .current_dir(dir.path())
            .args(["-j1", "-DwarningAsError=true", "Forgery.lean"])
            .output()
            .unwrap();
        let log = String::from_utf8_lossy(&out.stdout);
        assert!(
            !out.status.success()
                && log.contains("unsolved goals")
                && !log.contains("invalid FIR subject"),
            "{source}: {log}"
        );
    }
}

#[test]
#[ignore = "requires Lean 4 on PATH"]
fn rejects_forged_effects_and_postconditions_on_reachable_invocations() {
    // The input was initialized before the call; a no-op is not a write.
    reject_summaries(
        "void maybe(int *p,int c){if(c)*p=9;} void f(void){int x=3;maybe(&x,0);}",
        &[|c| c["params"][0]["initializes"] = true.into()],
    );
    // Preserve the same displacement and all caller bounds, but omit the write.
    reject_summaries(
        "void set(int *p){*p=7;} void f(void){int x=3;set(&x);}",
        &[|c| {
            let e = &mut c["params"][0];
            e["read"] = true.into();
            e["write"] = false.into();
            e["initializes"] = false.into();
        }],
    );
    reject_summaries("void maybe(int *p,int c){if(c)free(p);} void f(void){int *p=malloc(4);maybe(p,0);free(p);}",
        &[|c| c["params"][0]["consumes"] = true.into()]);
    // Unknown caller initialization/release claims cannot mask a missing
    // effect. The proof must still account for the actual callee step.
    reject_summaries(
        "int get(int *p){return *p;} int f(int c){int x;if(c)x=1;return get(&x);}",
        &[|c| {
            c["params"][0]["read"] = false.into();
            c["params"][0]["write"] = true.into();
        }],
    );
    reject_summaries("void drop(int *p){free(p);} void f(int c){int *p=malloc(4);if(!p)return;if(c)free(p);drop(p);}",
        &[|c| {
            let e = &mut c["params"][0];
            e["mayFree"] = false.into();
            e["consumes"] = false.into();
            e["releaseOffset"] = Value::Null;
        }]);
}

#[test]
#[ignore = "requires Lean 4 on PATH"]
fn rejects_wrong_return_origin_relative_offset_and_fresh_facts() {
    reject_summaries(
        "int *id(int *p,int *q){return p;} void f(void){int x;int y;int *r=id(&x,&y);}",
        &[
            |c| c["returned"][0]["parameter"] = 1.into(),
            |c| c["resultOffset"]["value"] = 1.into(),
        ],
    );
    reject_summaries(
        "int *make(void){return malloc(4);} void f(void){int *p=make();free(p);}",
        &[
            |c| c["region"]["prefix"] = 1.into(),
            |c| c["region"]["len"]["value"] = 2.into(),
        ],
    );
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
