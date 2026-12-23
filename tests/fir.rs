use foxguard::fir::{
    lower_c, Action, Block, BlockId, Edge, Expr, FunctionId, LocalId, Place, Type, ValueId,
};
use std::io::Write;
use std::process::{Command, Stdio};

fn ends(block: &Block) -> Vec<usize> {
    block
        .instructions
        .iter()
        .filter_map(|i| match i.action {
            Action::Dead { local } => Some(local.0),
            _ => None,
        })
        .collect()
}

#[test]
fn shadowed_local_and_indirect_store_have_distinct_places() {
    let src = "int f(int x) { int *p = &x; { int x = 8; *p = x; } return x; }";
    let module = lower_c(src).unwrap();
    let f = &module.functions[0];
    assert_eq!(f.locals[1].ty, Type::IntPtr);
    let block = &f.blocks[0];
    let mut stores = block.instructions.iter().filter_map(|i| match i.action {
        Action::Store { place, value } => Some((place, value)),
        _ => None,
    });
    let expr = |v: ValueId| match &block.instructions[v.0].action {
        Action::Eval { expr, .. } => expr,
        _ => panic!("not a value"),
    };
    let (slot, address) = stores.next().unwrap();
    assert_eq!(slot, Place::Local(LocalId(1)));
    assert!(matches!(expr(address), Expr::Address { local: LocalId(0) }));
    let (slot, init) = stores.next().unwrap();
    assert_eq!(slot, Place::Local(LocalId(2)));
    assert!(matches!(expr(init), Expr::Int { value: 8 }));
    let (Place::Indirect(ptr), rhs) = stores.next().unwrap() else {
        panic!("missing indirect store")
    };
    assert!(matches!(
        expr(ptr),
        Expr::Read {
            place: Place::Local(LocalId(1))
        }
    ));
    assert!(matches!(
        expr(rhs),
        Expr::Read {
            place: Place::Local(LocalId(2))
        }
    ));
    let Edge::Return { value: Some(ret) } = block.terminator.edge else {
        panic!("missing return")
    };
    assert!(matches!(
        expr(ret),
        Expr::Read {
            place: Place::Local(LocalId(0))
        }
    ));
    assert_eq!(ends(block), [2, 1, 0]);
}

#[test]
fn short_circuit_guards_dereference_on_only_one_edge() {
    for (test, skip_true) in [("p && *p", false), ("!p || *p", true)] {
        let src = format!("int f(int *p) {{ if ({test}) return 1; else return 2; }}");
        let module = lower_c(&src).unwrap();
        let blocks = &module.functions[0].blocks;
        let Edge::Branch { yes, no, .. } = blocks[0].terminator.edge else {
            panic!("no guard")
        };
        let indirect = |b: &Block| {
            b.instructions.iter().any(|i| {
                matches!(
                    i.action,
                    Action::Eval {
                        expr: Expr::Read {
                            place: Place::Indirect(_)
                        },
                        ..
                    }
                )
            })
        };
        assert!(!indirect(&blocks[0]));
        assert!(indirect(&blocks[yes.0]));
        assert!(!indirect(&blocks[no.0]));
        let Edge::Branch { yes: a, no: b, .. } = blocks[yes.0].terminator.edge else {
            panic!("no second condition")
        };
        assert_eq!(no, if skip_true { a } else { b });
        assert_eq!(blocks.len(), 4, "both arms return, so no join is reachable");
    }
}

#[test]
fn loop_transfers_end_only_the_scopes_they_leave() {
    let module = lower_c("int f(int n) { while (n) { int i = n; n--; if (i == 3) continue; { int x = i; if (x == 1) break; } } return n; }").unwrap();
    let blocks = &module.functions[0].blocks;
    let Edge::Jump { target: head } = blocks[0].terminator.edge else {
        panic!()
    };
    let Edge::Branch { no: exit, .. } = blocks[head.0].terminator.edge else {
        panic!()
    };
    let mut back_edges = Vec::new();
    let mut breaks = Vec::new();
    for block in blocks {
        if let Edge::Jump { target } = block.terminator.edge {
            if target == head && !ends(block).is_empty() {
                back_edges.push(ends(block));
            }
            if target == exit {
                breaks.push(ends(block));
            }
        }
    }
    back_edges.sort();
    assert_eq!(back_edges, [vec![1], vec![2, 1]]);
    assert_eq!(breaks, [vec![2, 1]]);
    assert_eq!(ends(&blocks[exit.0]), [0]);
}

#[test]
fn branches_join_before_a_typed_call_and_void_fallthrough() {
    let src = "void set(int *p, int v) { *p = v; }\nvoid choose(int *p, int n) { int x; if (n) x = 2; else x = 7; set(p, x); }";
    let m = lower_c(src).unwrap();
    let blocks = &m.functions[1].blocks;
    let branch: Vec<BlockId> = blocks[0].terminator.edge.successors().collect();
    let join = |id: BlockId| blocks[id.0].terminator.edge.successors().next().unwrap();
    assert_eq!(join(branch[0]), join(branch[1]));
    let tail = &blocks[join(branch[0]).0];
    let call = tail.instructions.iter().find(|i| matches!(&i.action,
        Action::Eval { ty: Type::Void, expr: Expr::Call { function: FunctionId(0), args } } if args.len() == 2)).unwrap();
    assert_eq!(&src[call.span.start_byte..call.span.end_byte], "set(p, x)");
    assert_eq!(call.span.line, 2);
    assert!(matches!(tail.terminator.edge, Edge::Return { value: None }));
}

#[test]
fn null_is_contextual_and_recursive_calls_resolve() {
    let m = lower_c("int *pick(int *p, int n) { if (0 == p) return 0; if (n) return pick(p, n - 1); return p; }").unwrap();
    let actions = || {
        m.functions[0]
            .blocks
            .iter()
            .flat_map(|b| &b.instructions)
            .map(|i| &i.action)
    };
    assert_eq!(
        actions()
            .filter(|a| matches!(
                a,
                Action::Eval {
                    ty: Type::IntPtr,
                    expr: Expr::Null
                }
            ))
            .count(),
        2
    );
    assert!(actions().any(|a| matches!(
        a,
        Action::Eval {
            ty: Type::IntPtr,
            expr: Expr::Call {
                function: FunctionId(0),
                ..
            }
        }
    )));
}

#[test]
fn unsupported_or_ill_typed_operations_cannot_disappear() {
    for src in [
        "",
        "int f( {",
        "#define X 3\nint f(void) { return X; }",
        "int global;",
        "int f(void) { int x, y; return x; }",
        "int f(void) { volatile int v; return v; }",
        "int f(int p) { return *p; }",
        "int f(int *p) { return p; }",
        "int f(void) { int *p = 3; return 0; }",
        "int f(int x) { int x = 1; return x; }",
        "int f(void) { { int x = 1; } return x; }",
        "int f(int x) { if (x) return 1; }",
        "void f(void) { break; }",
        "void f(void) { return; unknown(); }",
        "int f(void) { return 010; }",
        "int f(void) { return 2147483648; }",
        "int f(int x) { return x++ + x; }",
        "int f(void) { return unknown(); }",
        "int f(int x) { return f(); }",
        "int f(void) { return f(1); }",
        "int f(int *x) { return f(2); }",
        "int f(int x) { int f = 0; return f(x); }",
        "int f(void) { return 1; } int f(void) { return 2; }",
        "int f(int x) { return f(x) + x; }",
    ] {
        assert!(lower_c(src).is_err(), "unexpectedly lowered {src}");
    }
    let deep = format!(
        "int f(void) {{ return {}0{}; }}",
        "(".repeat(128),
        ")".repeat(128)
    );
    assert!(lower_c(&deep).unwrap_err().message.contains("nesting"));
}

#[test]
fn cli_output_is_deterministic_and_errors_are_atomic() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.c");
    let src = "int pick(int *p) { if (p) return *p; return 0; }\n";
    std::fs::write(&path, src).unwrap();
    let file = || {
        Command::new(env!("CARGO_BIN_EXE_foxguard"))
            .arg("fir")
            .arg(&path)
            .output()
            .unwrap()
    };
    let output = file();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schemaVersion"], foxguard::fir::SCHEMA_VERSION);
    assert_eq!(
        report["functions"][0]["blocks"][0]["terminator"]["kind"],
        "branch"
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_foxguard"))
        .args(["fir", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(src.as_bytes())
        .unwrap();
    assert_eq!(child.wait_with_output().unwrap().stdout, output.stdout);
    std::fs::write(&path, format!("{src}int bad(void) {{ return missing; }}")).unwrap();
    let bad = file();
    assert_eq!(bad.status.code(), Some(2));
    assert!(bad.stdout.is_empty());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("test.c:2:24: unbound local `missing`"));
    std::fs::write(&path, vec![b' '; 1024 * 1024 + 1]).unwrap();
    let oversize = file();
    assert_eq!(oversize.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&oversize.stderr).contains("exceeds 1 MiB"));
}
