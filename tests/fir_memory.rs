use foxguard::fir::{check_ownership, lower_c, OwnershipCode, OwnershipCode::*};
use std::process::Command;

fn expect(source: &str, codes: &[OwnershipCode]) {
    let module = lower_c(source).unwrap_or_else(|e| panic!("{e}: {source}"));
    let report = check_ownership(&module).unwrap();
    let actual = report
        .diagnostics
        .iter()
        .map(|d| d.code)
        .collect::<Vec<_>>();
    assert_eq!(actual, codes, "{source}\n{:#?}", report.diagnostics);
}

#[test]
fn array_initializers_and_element_writes_are_not_whole_array_writes() {
    expect("int f(void) { int a[3] = { 1 }; return a[2]; }", &[]);
    expect(
        "int f(void) { int a[] = { 1, 2 }; return a[2]; }",
        &[OutOfBounds],
    );
    expect(
        "int f(void) { int a[2]; a[1] = 7; return a[0]; }",
        &[UninitializedRead],
    );
    expect(
        "int f(int c) { int a[2]; if(c) a[1]=1; else a[1]=2; return a[1]; }",
        &[],
    );
    expect(
        "int f(int c) { int a[2]; if(c) a[1]=1; return a[1]; }",
        &[UninitializedRead],
    );
    expect("int f(int i) { int a[5]; a[i]=2; return a[i]; }", &[]);
    expect(
        "int f(void) { int a[2]; int *p = &a[1]; *p = 4; return a[1]; }",
        &[],
    );
    expect(
        "int *f(void) { int a[4]; return a + 1; }",
        &[EscapingBorrow],
    );
    expect(
        "int f(void) { int *p; { int a[2] = {0}; p = a + 1; } return *p; }",
        &[ExpiredBorrow],
    );
}

#[test]
fn pointer_arithmetic_is_element_scaled_and_one_past_is_not_dereferenceable() {
    expect(
        "int f(void) { int a[3] = {0}; int *p = &a[3]; --p; return *p; }",
        &[],
    );
    expect(
        "int f(void) { int a[3] = {0}; int *p = 2 + a; p++; p -= 2; p += 1; return p[-1]; }",
        &[],
    );
    expect(
        "int f(void) { int a[2] = {0}; int *q = a + 2; return *q; }",
        &[OutOfBounds],
    );
    expect(
        "int f(void) { int a[2] = {0}; int *q = a + 3; return 0; }",
        &[OutOfBounds],
    );
    expect(
        "int f(void) { int a[2]; a[-1] = 1; return 0; }",
        &[OutOfBounds],
    );
    expect(
        "int f(void) { int a[2]; int *p = a; p[2] = 7; return 0; }",
        &[OutOfBounds],
    );
    expect(
        "int f(void) { int a[2]; int b[2]; return a - b; }",
        &[InvalidPointerDifference],
    );
    expect(
        "int f(void) { int a[3] = {0}; int *p = a+3; int n=p-a; return a[n]; }",
        &[OutOfBounds],
    );
    expect("int f(int x) { int *p = &x; return p[1]; }", &[OutOfBounds]);
    expect(
        "void f(void) { int *p = malloc(8); if (!p) return; free(p + 1); free(p); }",
        &[InvalidFree],
    );
}

#[test]
fn dynamic_extents_and_call_offsets_preserve_element_identity() {
    expect("void f(int n) { int *p = malloc(n * sizeof *p); if(!p) return; p[n-1]=1; p[n]=2; free(p); }", &[OutOfBounds]);
    expect(
        "void f(int n) { int *p = calloc(n, sizeof(int)); if(!p) return; p[n+1]=2; free(p); }",
        &[OutOfBounds],
    );
    expect(
        "void f(void) { int n=3; int *p=malloc(n*4); if(!p) return; p[1]=2; int v=p[2]; free(p); }",
        &[UninitializedRead],
    );
    expect(
        "void f(void) { int a[2]; int *p=malloc(sizeof a); if(!p) return; p[2]=3; free(p); }",
        &[OutOfBounds],
    );
    expect(
        "void f(void) { int n=0; int *p=malloc(n); free(p); }",
        &[InvalidSize],
    );
    expect(
        "void f(void) { int *p=calloc(1073741824,4); free(p); }",
        &[InvalidSize],
    );
    expect(
        "int get(int a[], int i) { return a[i]; } int f(void) { int a[3]={1}; return get(a,3); }",
        &[OutOfBounds],
    );
    expect(
        "void set(int *a) { a[1]=5; } int f(void) { int a[3]; set(a+1); return a[2]; }",
        &[],
    );
    expect("int *next(int *p) { return p+1; } int f(void) { int a[2]={1}; int *p=next(a); return p[1]; }", &[OutOfBounds]);
    expect("int *make(int n) { return calloc(n,4); } void f(void) { int *p=make(2); if(!p) return; p[2]=2; free(p); }", &[OutOfBounds]);
}

#[test]
fn realloc_failure_keeps_old_storage_success_consumes_it() {
    let start =
        "void f(void) { int *p=calloc(2,4); if(!p) return; int *old=p; int *q=realloc(p, 16);";
    let fail = "if(!q) { old[1]=1; free(p); return; }";
    for (tail, codes) in [
        ("int v = q[1]; q[3]=1; free(q);", &[][..]),
        ("int v = q[2]; free(q);", &[UninitializedRead]),
        ("q[4]=2; free(q);", &[OutOfBounds]),
        ("old[0]=2; free(q);", &[UseAfterFree]),
        ("free(p); free(q);", &[DoubleFree]),
    ] {
        expect(&format!("{start} {fail} {tail} }}"), codes);
    }
    expect(
        "void f(void) { int *p=malloc(4); p=realloc(p,8); free(p); }",
        &[HeapLeak],
    );
    expect("void f(void) { int *p=realloc(NULL,8); free(p); }", &[]);
    expect(
        "void f(void) { int x=1; int *q=realloc(&x,8); free(q); }",
        &[InvalidFree],
    );
    expect(
        "void f(void) { int *p=malloc(4); free(p); int *q=realloc(p,8); free(q); }",
        &[UseAfterFree],
    );
}

#[test]
fn resize_shrinks_and_transfers_across_a_wrapper() {
    expect("void f(void) { int *p=malloc(12); if(!p)return; p[1]=3; int *q=realloc(p,8); if(!q){free(p); return;} int v=q[1]; q[2]=1; free(q); }", &[OutOfBounds]);
    expect("int *grow(int *p,int n){ return realloc(p,n*4); } void f(void){ int *p=calloc(2,4); if(!p)return; int *q=grow(p,4); if(!q){free(p);return;} int x=q[1]; free(q); }", &[]);
}

#[test]
fn malformed_and_unsupported_shapes_are_rejected() {
    for body in [
        "int a[0];",
        "int a[2]={1,2,3};",
        "int a[2][2];",
        "int a[n];",
        "int a[2]; a=0;",
        "int a[2]; int *p=a+a;",
        "int a[2]; int x=a*a;",
        "int x=1; x[1]=2;",
        "int *q=realloc(0,0);",
    ] {
        let source = format!("void f(int n) {{ {body} }}");
        assert!(lower_c(&source).is_err(), "accepted {source}");
    }
}

#[test]
fn cli_reports_subscript_and_related_array_declaration() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("bounds.c");
    std::fs::write(&file, "int f(void) {\n int a[2] = {1};\n return a[2];\n}").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_foxguard"))
        .args(["fir", "--check"])
        .arg(file)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let d = &json["diagnostics"][0];
    assert_eq!(d["code"], "outOfBounds");
    assert_eq!(d["span"]["line"], 3);
    assert_eq!(d["related"]["line"], 2);
}
