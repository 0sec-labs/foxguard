//! Exercise the executable specification with the same JSON as `foxguard fir`.
use foxguard::fir::lower_c;
use std::io::Write;
use std::process::{Command, Stdio};

#[test]
#[ignore = "requires Lean 4 on PATH"]
fn check_proofs_and_execute_fir_v3() {
    let dir = tempfile::tempdir().unwrap();
    let lean = || {
        let mut cmd = Command::new("lean");
        cmd.current_dir(dir.path())
            .env("LEAN_PATH", dir.path())
            .arg("-DwarningAsError=true");
        cmd
    };
    for name in [
        "Certificate",
        "Semantics",
        "Soundness",
        "Arithmetic",
        "Symbolic",
        "Flow",
        "Decode",
        "Contracts",
        "Validate",
        "SummaryProof",
        "MemoryProof",
        "MemoryMarks",
        "Kernel",
        "Run",
    ] {
        let file = format!("{name}.lean");
        std::fs::copy(format!("src/fir/{file}"), dir.path().join(&file)).unwrap();
        if name != "Run" {
            let output = lean()
                .args(["-o", &format!("{name}.olean"), &file])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{name}: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
    // Replay forged tables through the standalone Lean checker, not the Rust
    // verifier. A loop invariant must cover both entry and the last iteration.
    let module =
        lower_c("int f(int x){int a[4]={0};int i=0;while(i<4){a[i]=i;i++;}return a[3];}").unwrap();
    let evidence = serde_json::to_value(foxguard::fir::lean_input(&module).unwrap()).unwrap();
    let validate = |proposal: &serde_json::Value, expected: Option<&str>| {
        std::fs::write(
            dir.path().join("Input.json"),
            serde_json::to_vec(proposal).unwrap(),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("Check.lean"),
            r#"import Validate
#eval do
  let data ← IO.FS.readFile "Input.json"
  match Lean.Json.parse data >>= Foxguard.FIR.Validation.validate with
  | .error e => throw (IO.userError e)
  | .ok _ => pure ()
"#,
        )
        .unwrap();
        let out = lean().arg("Check.lean").output().unwrap();
        let log = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        match expected {
            None => assert!(out.status.success(), "{log}"),
            Some(reason) => assert!(!out.status.success() && log.contains(reason), "{log}"),
        }
    };
    validate(&evidence, None);
    let mut forged = evidence.clone();
    forged["entries"][0][0]["inputs"] = serde_json::json!([[0, 0, 1]]);
    validate(&forged, Some("unjustified input"));
    let mut forged = evidence.clone();
    let header = forged["program"]["functions"][0]["blocks"][0]["terminator"]["target"]
        .as_u64()
        .unwrap() as usize;
    let counter = forged["entries"][0][header]["scalars"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|row| row[1]["kind"] == "interval")
        .unwrap();
    counter[1]["upper"] = serde_json::json!(3);
    validate(&forged, Some("unjustified slot"));
    let mut missing = evidence;
    missing["entries"][0][header] = serde_json::Value::Null;
    validate(&missing, Some("feasible edge to omitted block"));
    // Both arguments are in bounds and initialized. Swapping the claims
    // still changes which actual cell the purported proof describes.
    let pair = lower_c(
        "int sum(int *p,int *q){return *p+*q;} int f(void){int a[2]={1,2};return sum(a,a+1);}",
    )
    .unwrap();
    let evidence = serde_json::to_value(foxguard::fir::lean_input(&pair).unwrap()).unwrap();
    validate(&evidence, None);
    for (kind, reason) in [
        ("inBounds", "operand does not justify"),
        ("initialized", "wrong projected offset"),
    ] {
        let mut forged = evidence.clone();
        let goal = forged["report"]["obligations"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|g| {
                g["function"] == "f"
                    && g["predicate"]["kind"] == kind
                    && g["predicate"]["offset"]["value"] == 1
                    && g["predicate"]["allowOnePast"] != true
            })
            .unwrap();
        goal["predicate"]["offset"]["value"] = 0.into();
        validate(&forged, Some(reason));
    }
    let mut forged = evidence.clone();
    forged["summaries"][0]["params"][0]["offset"] = serde_json::json!({
        "kind":"affine","parameter":1,"coefficient":1,"bias":0
    });
    validate(&forged, Some("invalid summary parameter"));
    let mut missing = evidence;
    missing["summaries"].as_array_mut().unwrap().pop();
    validate(&missing, Some("incomplete summary table"));
    // A valid theorem for this precise allocation cannot back the opposite verdict.
    let alloc = lower_c("void f(void){int *p=malloc(4);free(p);}").unwrap();
    let mut changed = serde_json::to_value(foxguard::fir::lean_input(&alloc).unwrap()).unwrap();
    let claims = changed["report"]["obligations"].as_array_mut().unwrap();
    let id = claims
        .iter()
        .position(|o| o["predicate"]["kind"] == "allocationSize")
        .unwrap();
    claims[id]["status"] = "violated".into();
    std::fs::write(
        dir.path().join("Input.json"),
        serde_json::to_vec(&changed).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("Check.lean"),
        format!(
            r#"import Validate
open Foxguard
theorem sizeProof : allocation ⟨4,4⟩ ⟨4,4294967295⟩ true := by apply certifyAllocation <;> decide
#eval do FIR.Validation.replay (← IO.FS.readFile "Input.json") #[({id}, .size sizeProof)]
"#
        ),
    )
    .unwrap();
    let err = lean().arg("Check.lean").output().unwrap();
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&err.stdout),
        String::from_utf8_lossy(&err.stderr)
    );
    assert!(
        !err.status.success() && log.contains("allocation does not match theorem"),
        "{log}"
    );
    // A false verdict must fail even without invoking the JSON validator.
    // This is a real reachable PC, not just a contradictory interval.
    std::fs::write(
        dir.path().join("Counterexample.lean"),
        r#"import Kernel
open Foxguard.FIR Foxguard.FIR.Kernel
def p : Program := #[⟨.void,0,#[],#[⟨#[.eval .int (.int 0),
    .eval .ptr (.allocate 0 false)],.ret none⟩]⟩]
def initial : Machine := ⟨#[],⟨0,0,#[],#[],[],none⟩,[],[]⟩
def second : Machine := ⟨#[],⟨0,0,#[],#[some (.int 0)],[],none⟩,[],[]⟩
example (bad : Acceptance p ⟨[(0,0,1,.bytes true)],#[]⟩) : False := by
  have entry : enter p 0 #[] #[] [] [] = .ok initial := by
    unfold p initial
    fir_enter
  have path : Reaches p initial (.running second) := .last rfl
  have wrong := (validator_sound bad entry path).1.1
  change (Except.error Fault.invalidSize : Checked Nat) = .ok 0 at wrong
  contradiction
"#,
    )
    .unwrap();
    let proof = lean().arg("Counterexample.lean").output().unwrap();
    assert!(
        proof.status.success(),
        "{}",
        String::from_utf8_lossy(&proof.stdout)
    );
    let cases = |args: &[&str], examples: &[(&str, &str)]| {
        let mut child = lean()
            .args(["--run", "Run.lean"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        for (src, _) in examples {
            let program = lower_c(src).unwrap_or_else(|e| panic!("{src}: {e}"));
            serde_json::to_writer(&mut input, &program).unwrap();
            writeln!(input).unwrap();
        }
        drop(input);
        let out = child.wait_with_output().unwrap();
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(
            out.status.success(),
            "{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(stdout.lines().count(), examples.len(), "{stdout}");
        for ((src, expected), actual) in examples.iter().zip(stdout.lines()) {
            assert_eq!(actual, *expected, "{src}");
        }
    };
    let resize = "int f(void){int *p=malloc(4);if(!p)return -1;*p=41;int *q=realloc(p,8);if(!q){int x=*p;free(p);return x;}int x=q[0]+1;free(q);return x;}";
    cases(&[],&[
        ("int f(void){int a[4]={3,5};int i=0;int x=0;while(i<4){x=x+a[i];i++;}return x;}","return 8"),
        ("void set(int *p){*p=8;} int f(void){int x;set(&x);return x;}","return 8"),
        ("int sum(int n){if(n<=0)return 0;int t=sum(n-1);return t+n;}int f(void){return sum(5);}","return 15"),
        ("int f(void){int *p=calloc(2,4);if(!p)return -1;int x=p[1];free(p);return x;}","return 0"),
        (resize,"return 42"),
        ("int get(int n){int i=(n*100000+100000)*100000;return i;}int f(void){return get(-1);}","return 0"),
        ("int get(int *p,int *q){int a[2]={0};return a[q-p];}int f(void){int x[2];return get(x,x+2);}","fault Foxguard.FIR.Fault.outOfBounds"),
        ("int *pick(int *p,int *q,int c){if(c)return p;return q;}int f(void){int x[2]={0};int *t=pick(x,x+2,0);return *t;}","fault Foxguard.FIR.Fault.outOfBounds"),
        ("int f(void){int *p=calloc(1,4);int *q=realloc(p,8);return q[1];}","fault Foxguard.FIR.Fault.uninitialized"),
        ("int f(void){int *p=malloc(4);int *q=realloc(p,8);return *p;}","fault Foxguard.FIR.Fault.expired"),
        ("int f(void){int *p=malloc(4);free(p);return *p;}","fault Foxguard.FIR.Fault.expired"),
        ("int f(void){int *p;int i=0;while(i<2){int x=4;if(i==0)p=&x;else return *p;i++;}return 0;}","fault Foxguard.FIR.Fault.expired"),
        ("int *f(void){int x=1;return &x;}","fault Foxguard.FIR.Fault.expired"),
        ("int f(void){int a[2];int *p=a+2;return p-a;}","return 2"),
        ("int f(void){int a[2];int *p=a+2;return *p;}","fault Foxguard.FIR.Fault.outOfBounds"),
        ("int f(void){int a[2];int b[2];return a-b;}","fault Foxguard.FIR.Fault.differentObjects"),
        ("int f(void){int *p=0;return *p;}","fault Foxguard.FIR.Fault.nullPointer"),
        ("int f(void){int n=0;int *p=malloc(n);return 0;}","fault Foxguard.FIR.Fault.invalidSize"),
        ("void f(void){int *p=malloc(8);free(p+1);}","fault Foxguard.FIR.Fault.invalidRelease"),
        ("void f(void){free(0);}","return void"),
        ("int f(void){return -7/3 + -7%3;}","return -3"),
        ("int f(void){return (~1 & 7) ^ 2;}","return 4"),
        ("int f(void){return 2147483647+1;}","fault Foxguard.FIR.Fault.overflow"),
        ("int f(void){return 1/0;}","fault Foxguard.FIR.Fault.divideByZero"),
        ("int f(void){while(1){}return 1;}","exhausted"),
    ]);
    cases(&["200", "10"], &[(resize, "return 41")]);
    cases(&["200", "0"], &[(resize, "return -1")]);
    cases(
        &["200", "1", "null", "17"],
        &[(
            "int f(int *p,int x){if(p && *p)return 1;return x;}",
            "return 17",
        )],
    );
}
