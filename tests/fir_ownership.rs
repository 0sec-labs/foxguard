use foxguard::fir::{check_ownership, lower_c, OwnershipCode::*, OwnershipDiagnostic};
use std::io::Write;
use std::process::{Command, Stdio};

fn check(source: &str) -> Vec<OwnershipDiagnostic<'_>> {
    let module = lower_c(source).unwrap_or_else(|e| panic!("{e}: {source}"));
    check_ownership(&module).unwrap().diagnostics
}

fn clean(source: &str) {
    let errors = check(source);
    assert!(errors.is_empty(), "{errors:#?}: {source}");
}

#[test]
fn shared_reads_are_allowed_and_writes_need_exclusivity() {
    clean("int f(int x) { int *p = &x; int *q = p; return *p + *q + x; }");
    clean("int f(int x) { int *p = &x; *p = *p + 1; return x; }");
    clean("int f(int x) { int *p = &x; int *q = p; *q = 2; return x; }");
    for (src, site) in [
        ("int f(int x) { int *p = &x; x = 2; return *p; }", "x = 2"),
        (
            "int f(int x) { int *p = &x; int y = x; *p = 1; return y; }",
            "x",
        ),
        (
            "int f(int x) { int *p = &x; int *q = p; *q = 1; return *p; }",
            "*q = 1",
        ),
        (
            "int f(int x) { int *p = &x; int *q = &x; *q = 1; *p = 2; return x; }",
            "*q = 1",
        ),
        (
            "int f(int x) { int *p = &x; int *q = &x; *p = *q; return x; }",
            "*q",
        ),
        (
            "int f(int x) { int *p = &x; x = 2; int *q = p; return *q; }",
            "x = 2",
        ),
    ] {
        let errors = check(src);
        let [d] = errors.as_slice() else {
            panic!("{src}: {errors:?}")
        };
        assert_eq!(d.code, BorrowConflict);
        assert_eq!(&src[d.span.start_byte..d.span.end_byte], site);
        let related = d.related.unwrap();
        assert_eq!(&src[related.start_byte..related.end_byte], "p");
    }
}

#[test]
fn loans_end_at_last_use_and_do_not_cross_rebinding_or_disjoint_paths() {
    clean("int f(int x) { int *p = &x; int y = *p; x = 3; return x + y; }");
    clean("int f(int x, int y) { int *p = &x; x = 3; p = &y; return *p; }");
    clean("int f(int x, int c) { int *p = &x; if (c) { x = 1; return x; } return *p; }");
    clean("int f(int x) { int *p = &x; if (0) x = 1; { int x = 1; x++; } return *p; }");
    clean("int f(int x) { int *p = &x; int *q = &x; q = 0; *p = 4; return x; }");
    clean("int f(int x) { int *p = &x; int *q = p; p = 0; *q = 5; return x; }");
}

#[test]
fn initialization_requires_a_write_on_every_incoming_path() {
    clean("int f(int c) { int x; if (c) x = 1; else x = 2; return x; }");
    clean("int f(void) { int x; int *p = &x; *p = 7; return x; }");
    for src in [
        "int f(int c) { int x; if (c) x = 1; return x; }",
        "int f(void) { int x = x; return x; }",
        "int f(void) { int *p; return *p; }",
        "int f(void) { int x; int *p = &x; return *p; }",
        "int f(int c) { int x; while (c) { x = 1; c--; } return x; }",
        "int f(int c) { int x; int y; int *p = &x; if (c) p = &y; *p = 1; return x; }",
    ] {
        let errors = check(src);
        assert_eq!(
            errors.iter().map(|d| d.code).collect::<Vec<_>>(),
            [UninitializedRead],
            "{src}"
        );
    }
}

#[test]
fn expired_storage_does_not_revive_on_shadowing_or_on_a_back_edge() {
    clean("int f(void) { int *p; { int x = 1; p = &x; } int y = 2; p = &y; return *p; }");
    for src in [
        "int f(void) { int *p; { int x = 1; p = &x; } int x = 2; return *p; }",
        "int f(int n) { int *p = 0; while (n) { int x = n; if (n == 1) return *p; p = &x; n--; } return 1; }",
        "int f(int n) { int *p = 0; while (n) { int x = n; p = &x; break; } return *p; }",
        "int f(int n) { int *p = 0; while (n) { int x = n; p = &x; n--; continue; } return *p; }",
    ] {
        let errors = check(src);
        let expired: Vec<_> = errors.iter().filter(|d| d.code == ExpiredBorrow).collect();
        assert_eq!(expired.len(), 1, "{src}: {errors:?}");
        let owner = expired[0].related.unwrap();
        assert_eq!(&src[owner.start_byte..owner.end_byte], "x");
    }
}

#[test]
fn loop_carried_loans_reach_a_fixed_point_without_duplicate_findings() {
    let src =
        "int f(int x, int n) { int *p = &x; while (n) { int y = *p; x = y; n--; } return x; }";
    let errors = check(src);
    let [d] = errors.as_slice() else {
        panic!("{errors:?}")
    };
    assert_eq!(d.code, BorrowConflict);
    assert_eq!(&src[d.span.start_byte..d.span.end_byte], "x = y");
    clean("int f(int x, int n) { while (n) { int *p = &x; int y = *p; x = y; n--; } return x; }");
}

#[test]
fn stack_addresses_cannot_escape_even_through_returned_aliases() {
    clean("int *id(int *p) { return p; } int *f(int *p) { return id(p); }");
    for src in [
        "int *f(int x) { return &x; }",
        "int *f(void) { int x = 1; int *p = &x; return p; }",
        "int *id(int *p) { return p; } int *f(int x) { return id(&x); }",
        "int *id(int *p, int n) { if (n) return id(p, n - 1); return p; } int *f(int x) { return id(&x, 3); }",
    ] {
        let errors = check(src);
        let [d] = errors.as_slice() else { panic!("{src}: {errors:?}") };
        assert_eq!(d.function, "f");
        assert_eq!(d.code, EscapingBorrow);
        let span = d.related.unwrap();
        assert_eq!(&src[span.start_byte..span.end_byte], "x");
    }
}

#[test]
fn calls_distinguish_output_parameters_from_reads_and_check_overlap() {
    clean("void set(int *p) { *p = 2; } int f(void) { int x; set(&x); return x; }");
    clean("int get(int *p, int *q) { return *p + *q; } int f(int x) { return get(&x, &x); }");
    clean("void set(int *p) { *p = 2; } void wrap(int *p) { set(p); } int f(void) { int x; wrap(&x); return x; }");
    for (src, expected) in [
        ("void set(int *p, int c) { if (c) *p = 1; } int f(int c) { int x; set(&x, c); return x; }", UninitializedRead),
        ("int read(int *p) { return *p; } int f(void) { int x; return read(&x); }", UninitializedRead),
        ("void inc(int *p) { (*p)++; } int f(void) { int x; inc(&x); return x; }", UninitializedRead),
        ("void copy(int *p, int *q) { *p = *q; } void f(int x) { copy(&x, &x); }", BorrowConflict),
        ("void set(int *p) { *p = 2; } int f(int x) { int *p = &x; set(&x); return *p; }", BorrowConflict),
        ("int *id(int *p) { return p; } int f(int x) { int *p = id(&x); x = 4; return *p; }", BorrowConflict),
    ] {
        let errors = check(src);
        let [d] = errors.as_slice() else { panic!("{src}: {errors:?}") };
        assert_eq!((d.function, d.code), ("f", expected), "{src}");
    }
}

#[test]
fn null_guards_refine_each_edge_including_short_circuit_and_calls() {
    clean("int f(int c) { int *p = 0; if (c) p = &c; if (p && *p) return *p; return 0; }");
    clean("int f(int *p) { if (0 == p || *p == 1) return 0; return *p; } int g(void) { return f(0); }");
    clean("int f(int *p) { if (p != 0) return *p; return 2; } int g(void) { return f(0); }");
    for src in [
        "int f(void) { int *p = 0; return *p; }",
        "int f(int *p) { if (!p) return *p; return 0; }",
        "int f(int c) { int *p = 0; if (c) p = &c; return *p; }",
        "int get(int *p) { return *p; } int f(void) { return get(0); }",
        "int *id(int *p) { return p; } int f(void) { int *q = id(0); return *q; }",
    ] {
        let errors = check(src);
        assert_eq!(
            errors.iter().map(|d| d.code).collect::<Vec<_>>(),
            [NullDereference],
            "{src}"
        );
    }
}

#[test]
fn check_cli_reports_json_and_distinguishes_findings_from_invalid_input() {
    let run = |input: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_foxguard"))
            .args(["fir", "--check", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let valid = run("int f(int x) { int *p = &x; *p = 2; return x; }");
    assert!(
        valid.status.success(),
        "{}",
        String::from_utf8_lossy(&valid.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&valid.stdout).unwrap();
    assert_eq!(report["diagnostics"], serde_json::json!([]));
    let src = "int f(int x) {\n int *p = &x;\n x = 2;\n return *p;\n}";
    let bad = run(src);
    assert_eq!(bad.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&bad.stdout).unwrap();
    assert_eq!(report["functionsChecked"], 1);
    let d = &report["diagnostics"][0];
    assert_eq!(d["code"], "borrowConflict");
    assert_eq!(d["span"]["line"], 3);
    assert_eq!(d["related"]["line"], 2);
    assert_eq!(bad.stdout, run(src).stdout);
    let unsupported = run("int f(void) { return missing; }");
    assert_eq!(unsupported.status.code(), Some(2));
    assert!(unsupported.stdout.is_empty());
    assert!(String::from_utf8_lossy(&unsupported.stderr).contains("unbound local"));
}
