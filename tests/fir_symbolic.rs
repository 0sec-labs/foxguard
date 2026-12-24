use foxguard::fir::{check_ownership, lower_c, OwnershipCode, OwnershipCode::*};
use std::process::Command;

fn expect(src: &str, codes: &[OwnershipCode]) {
    let module = lower_c(src).unwrap_or_else(|e| panic!("{src}: {e}"));
    let report = check_ownership(&module).unwrap();
    let actual = report
        .diagnostics
        .iter()
        .map(|d| d.code)
        .collect::<Vec<_>>();
    assert_eq!(actual, codes, "{src}: {:#?}", report.diagnostics);
}

#[test]
fn contradicted_guards_prune_dead_ownership_and_memory_effects() {
    for src in [
        "int f(int i) { int x; if (i < 0 && i >= 0) return x; return 1; }",
        "int f(int i) { int x; if (i != 3 && i == 3) return x; return 0; }",
        "int f(int i) { int x; if (i) { if (!i) return x; } return 0; }",
        "int f(int n) { int x; int m=n+1; if (m>4 && n<4) return x; return 1; }",
        "void f(int i) { int *p = malloc(4); if (i<2 && i>5) free(p); free(p); }",
        "int f(int x,int n) { int *p=&x; if (n==0 && n!=0) x=2; return *p; }",
        "int f(int i,int n) { int x; if (i<n && n<=i) return x; return 1; }",
    ] {
        expect(src, &[]);
    }
    expect(
        "int f(int i) { int x; if (i<=0 && i>=0) return x; return 1; }",
        &[UninitializedRead],
    );
}

#[test]
fn normalization_does_not_drop_a_feasible_branch_after_cancellation() {
    // n = -1 evaluates to zero with no signed overflow at any FIR step.
    for expr in ["(n*100000+100000)*100000", "(100000-n*100000)*100000"] {
        expect(
            &format!("int f(int n){{int x;int i={expr};if(i==0)return x;return 1;}}"),
            &[UninitializedRead],
        );
    }
}

#[test]
fn symbolic_indices_compare_to_constant_and_parameter_lengths() {
    expect(
        "int f(int i){ int a[4]={0}; if(i<0 || i>=4) return 0; return a[i]; }",
        &[],
    );
    expect("int f(int i){ int a[4]={0}; return a[i]; }", &[]);
    expect(
        "int f(int i){ int a[4]={0}; if(i<0) return a[i]; return 0; }",
        &[OutOfBounds],
    );
    expect(
        "int f(int i){ int a[4]={0}; if(i<4) return 0; return a[i]; }",
        &[OutOfBounds],
    );
    expect(
        "int f(int i){ int a[4]={0}; if(i>=0 && i<=4) return a[i]; return 0; }",
        &[PossibleOutOfBounds],
    );
    expect(
        "void f(int n,int i){ int *p=calloc(n,4); if(!p)return; if(i>=n) p[i]=2; free(p); }",
        &[OutOfBounds],
    );
    expect(
        "void f(int n,int i){ int *p=calloc(n,4); if(!p)return; if(i>=0 && i<n) p[i]=2; free(p); }",
        &[],
    );
    expect(
        "void f(int n){ if(n<=0){int *p=malloc(n*4); free(p);} }",
        &[InvalidSize],
    );
}

#[test]
fn arithmetic_and_joins_keep_finite_ranges_without_equating_independent_values() {
    expect(
        "int f(int c){ int a[4]={0}; int i; if(c)i=1;else i=2; return a[i*2]; }",
        &[PossibleOutOfBounds],
    );
    expect(
        "int f(int c){ int a[4]={0}; int i; if(c)i=4;else i=6; return a[i]; }",
        &[OutOfBounds],
    );
    expect(
        "int f(int i){ int a[4]={0}; if(i>=2 && i<=3)return a[i*i];return 0; }",
        &[OutOfBounds],
    );
    expect("int f(int i){ int a[4]={0}; return a[i&3]; }", &[]);
    expect(
        "int f(int i){ int a[4]={0}; if(i>=0 && i<4)return a[3-i];return 0; }",
        &[],
    );
    expect(
        "int f(int i){ int a[3]; if(i!=1)return 0; a[1]=1; return a[i]; }",
        &[],
    );
    expect(
        "int f(int i,int j){ int x; if(i>=0 && i<=1 && j>=0 && j<=1 && i!=j)return x;return 0; }",
        &[UninitializedRead],
    );
}

#[test]
fn assignments_and_possible_alias_writes_kill_stale_facts() {
    expect(
        "int f(int n){ int x; if (n==0){ n=1; if(n!=0)return x; } return 0; }",
        &[UninitializedRead],
    );
    expect(
        "int f(int n){ int x; if(n==0){int *p=&n; *p=2; if(n>0)return x;} return 0; }",
        &[UninitializedRead],
    );
    expect("void set(int *p,int c){if(c)*p=2;} int f(int n,int c){ int x; if(n==0){set(&n,c); if(n>0)return x;} return 0; }", &[UninitializedRead]);
    expect(
        "int f(int n){ int x; int saved=n; if(n==0){n=1; if(saved!=0)return x;} return 0; }",
        &[],
    );
}

#[test]
fn loop_widening_preserves_body_and_exit_invariants() {
    expect("int f(void){ int a[100000000]; int i=0; while(i<100000000){a[i]=i; i++;} return a[99999999]; }", &[]);
    expect(
        "int f(void){ int a[4]={0}; int i=0; while(i<4){i++;} return a[i]; }",
        &[OutOfBounds],
    );
    expect(
        "int f(void){ int a[4]={0}; int i=3; while(i>=0){a[i]=0; i--;} return a[i]; }",
        &[OutOfBounds],
    );
    expect(
        "int f(void){ int x; int i=0; while(i<4){i++;} if(i!=4)return x;return 0; }",
        &[],
    );
    expect("int f(int n){if(n<=0)return 0; int *p=malloc(n*4); if(!p)return 0; int i=0; while(i<n){p[i]=i; i++;} int v=p[n-1]; free(p); return v; }", &[]);
}

#[test]
fn skipped_writes_and_early_exits_do_not_certify_a_fill() {
    for src in [
        "int f(int c){ int a[4]; int i=0; while(i<4){if(c)a[i]=i; i++;} return a[3]; }",
        "int f(void){ int a[4]; int i=0; while(i<4){if(i==2)break; a[i]=i; i++;} return a[3]; }",
        "int f(void){ int a[4]; int i=0; while(i<4){if(i==1){i++;continue;} a[i]=i; i++;} return a[1]; }",
        "int f(void){ int a[4]; int i=0; while(i<4){a[i]=i; i+=2;} return a[1]; }",
        "int f(int c){ int a[2]; int i; if(c)i=1;else i=0; a[i]=1; return a[0]; }",
    ] { expect(src, &[UninitializedRead]); }
}

#[test]
fn cli_distinguishes_an_off_by_one_range_from_a_definite_violation() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("loop.c");
    std::fs::write(
        &file,
        "void fill(void) {\n int a[4];\n int i=0;\n while(i<=4){ a[i]=i; i++; }\n}",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_foxguard"))
        .args(["fir", "--check"])
        .arg(file)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = report["diagnostics"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["code"], "possibleOutOfBounds");
    assert!(findings[0]["message"].as_str().unwrap().contains("0..=4"));
    assert_eq!(findings[0]["span"]["line"], 4);
    assert_eq!(findings[0]["related"]["line"], 2);
}
