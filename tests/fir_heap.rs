use foxguard::fir::{check_ownership, lower_c, OwnershipCode, OwnershipCode::*};
use std::process::Command;

fn expect(source: &str, codes: &[OwnershipCode]) {
    let module = lower_c(source).unwrap_or_else(|e| panic!("{e}: {source}"));
    let report = check_ownership(&module).unwrap();
    let actual: Vec<_> = report.diagnostics.iter().map(|d| d.code).collect();
    assert_eq!(actual, codes, "{source}\n{:#?}", report.diagnostics);
}

#[test]
fn raw_and_zeroed_allocations_differ_and_sizeof_does_not_read() {
    expect("#include <stdlib.h>\nint f(void) { int *p = malloc(sizeof *p); if (p == NULL) return 0; *p = 42; int n = *p; free(p); return n; }", &[]);
    expect("int f(void) { int x; int *p = calloc(1, sizeof x); if (!p) return 0; int n = *p; free(p); return n; }", &[]);
    expect("int f(void) { int *p = malloc(sizeof(int)); if (!p) return 0; int n = *p; free(p); return n; }", &[UninitializedRead]);
    expect(
        "void f(void) { int *p = malloc(4); *p = 1; free(p); }",
        &[NullDereference],
    );
    expect(
        "void f(void) { int *p = malloc(4); int *q = p; if (!q) return; *p = 3; free(q); }",
        &[],
    );
}

#[test]
fn aliases_share_exactly_one_obligation() {
    expect("void f(void) { int *p = malloc(4); int *q = p; p = 0; free(q); free(p); free(NULL); free(0); }", &[]);
    expect(
        "void f(void) { int *p = malloc(4); int *q = p; free(q); free(p); }",
        &[DoubleFree],
    );
    expect(
        "void f(void) { int *p = malloc(4); if (!p) return; int *q = p; free(p); *q = 5; }",
        &[UseAfterFree],
    );
    expect(
        "int f(void) { int *p = calloc(1,4); if (!p) return 0; int *q = p; free(q); return *p; }",
        &[UseAfterFree],
    );
    expect(
        "int *f(void) { int *p = malloc(4); free(p); return p; }",
        &[UseAfterFree],
    );
    expect("void f(int x) { int *p = &x; free(p); }", &[InvalidFree]);
    expect("int f(void) { int *p = calloc(1,4); if (!p) return 0; int *q = p; *p = 2; int n = *q; free(p); return n; }", &[BorrowConflict]);
}

#[test]
fn leaks_include_overwrites_discarded_results_and_partial_cleanup() {
    for source in [
        "void f(void) { malloc(4); }",
        "void f(void) { int *p = malloc(4); p = malloc(8); free(p); }",
        "void f(int c) { int *p = malloc(4); if (c) free(p); }",
        "void f(int c) { int *p = malloc(4); if (c) p = 0; free(p); }",
        "void f(int c) { int *p = malloc(4); if (c) return; if (c == 2) return; }",
        "int *f(int c) { int *p = malloc(4); if (c) p = 0; return p; }",
        "void f(void) { { int *p = malloc(4); } int *p = malloc(4); free(p); }",
    ] {
        expect(source, &[HeapLeak]);
    }
    expect(
        "void f(int c) { int *p; if (c) p = malloc(4); else p = calloc(2, 4); free(p); }",
        &[],
    );
    expect(
        "void f(int c) { int *p = malloc(4); if (!p) return; if (c) free(p); else free(p); }",
        &[],
    );
    expect("void f(void) { int *p = malloc(4); if (p) free(p); }", &[]);
    expect(
        "void f(int c) { int *p = malloc(4); if (c) free(p); free(p); }",
        &[DoubleFree],
    );
}

#[test]
fn factories_transfer_fresh_objects_and_preserve_initialization() {
    let defs = "int *make(void) { return malloc(4); } int *wrap(void) { return make(); } int *id(int *p) { return p; }";
    expect(
        &format!("{defs} void f(void) {{ int *a = make(); int *b = wrap(); free(a); free(b); }}"),
        &[],
    );
    expect(
        &format!("{defs} void f(void) {{ int *a = wrap(); int *b = id(a); free(b); }}"),
        &[],
    );
    expect(&format!("{defs} void f(void) {{ wrap(); }}"), &[HeapLeak]);
    expect(&format!("{defs} int f(void) {{ int *p = wrap(); if (!p) return 0; int x = *p; free(p); return x; }}"), &[UninitializedRead]);
    expect("int *make(void) { int *p = malloc(4); if (!p) return 0; *p = 7; return p; } int f(void) { int *q = make(); if (!q) return 0; int n = *q; free(q); return n; }", &[]);
    expect("void set(int *p) { *p = 3; } int f(void) { int *p = malloc(4); if (!p) return 0; set(p); int n = *p; free(p); return n; }", &[]);
}

#[test]
fn helper_release_effects_are_conditional_and_transitive() {
    let defs = "void drop(int *p) { if (p) free(p); } void consume(int *p) { drop(p); }";
    expect(
        &format!("{defs} void f(void) {{ int *p = malloc(4); consume(p); }}"),
        &[],
    );
    expect(
        &format!("{defs} void f(void) {{ int *p = malloc(4); consume(p); free(p); }}"),
        &[DoubleFree],
    );
    expect(
        &format!("{defs} void f(int x) {{ consume(&x); }}"),
        &[InvalidFree],
    );
    expect(
        &format!(
            "{defs} void f(void) {{ int *p = malloc(4); if (!p) return; consume(p); *p = 2; }}"
        ),
        &[UseAfterFree],
    );
    expect("void maybe(int *p, int c) { if (c) free(p); } void f(int c) { int *p = malloc(4); maybe(p,c); }", &[HeapLeak]);
    expect("void maybe(int *p, int c) { if (c) free(p); } void f(int c) { int *p = malloc(4); maybe(p,c); free(p); }", &[DoubleFree]);
}

#[test]
fn loop_reentry_resets_fresh_storage_not_old_aliases() {
    expect(
        "void f(int n) { while (n) { int *p = malloc(4); free(p); n--; } }",
        &[],
    );
    expect(
        "void f(int n) { while (n) { int *p = malloc(4); if (n == 1) break; free(p); n--; } }",
        &[HeapLeak],
    );
    expect("void f(int n) { int *old = 0; while (n) { int *p = malloc(4); if (old) *old = 1; old = p; free(p); n--; } }", &[UseAfterFree]);
}

#[test]
fn unsupported_sizes_and_shadowing_are_not_guessed() {
    for call in [
        "malloc(0)",
        "malloc(2)",
        "malloc(04)",
        "malloc()",
        "malloc(sizeof p)",
        "calloc(1)",
        "calloc(4294967295, 4)",
        "free()",
        "free(1)",
        "free(0, 0)",
        "realloc(0)",
        "realloc(p, 0)",
    ] {
        let src = format!("void f(int n) {{ int *p = 0; {call}; }}");
        assert!(lower_c(&src).is_err(), "accepted: {src}");
    }
    expect(
        "int malloc(int n) { return n; } int f(void) { return malloc(4); }",
        &[],
    );
    assert!(lower_c("void f(void) { int free = 1; free(0); }").is_err());
    assert!(lower_c("#include <other.h>\nvoid f(void) {}").is_err());
}

#[test]
fn cli_exports_heap_instructions_and_diagnostic_origins() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("heap.c");
    std::fs::write(
        &path,
        "void f(void) {\n int *p = calloc(2, sizeof(int));\n free(p);\n free(p);\n}",
    )
    .unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_foxguard"))
            .arg("fir")
            .args(args)
            .arg(&path)
            .output()
            .unwrap()
    };
    let export = run(&[]);
    assert!(
        export.status.success(),
        "{}",
        String::from_utf8_lossy(&export.stderr)
    );
    let ir: serde_json::Value = serde_json::from_slice(&export.stdout).unwrap();
    assert_eq!(ir["schemaVersion"], foxguard::fir::SCHEMA_VERSION);
    let instructions = ir["functions"][0]["blocks"][0]["instructions"]
        .as_array()
        .unwrap();
    let allocation = instructions
        .iter()
        .find(|i| i["expr"]["kind"] == "allocate")
        .unwrap();
    assert_eq!(allocation["expr"]["zeroed"], true);
    let bytes = allocation["expr"]["bytes"].as_u64().unwrap() as usize;
    let product = &instructions[bytes]["expr"];
    assert_eq!(product["op"], "mul");
    for (field, expected) in [("left", 2), ("right", 4)] {
        let id = product[field].as_u64().unwrap() as usize;
        assert_eq!(instructions[id]["expr"]["value"], expected);
    }
    assert_eq!(
        instructions
            .iter()
            .filter(|i| i["expr"]["kind"] == "free")
            .count(),
        2
    );
    let checked = run(&["--check"]);
    assert_eq!(checked.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
    let d = &report["diagnostics"][0];
    assert_eq!(d["code"], "doubleFree");
    assert_eq!(d["span"]["line"], 4);
    assert_eq!(d["related"]["line"], 2);
}
