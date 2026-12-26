use foxguard::fir::{
    check_ownership, lower_c, proof_obligations, Object, Predicate, ProofReport,
    ProofStatus::{self, *},
    Term,
};
use std::io::Write;
use std::process::{Command, Stdio};

fn prove(src: &str) -> ProofReport<'_> {
    let module = lower_c(src).unwrap_or_else(|e| panic!("{e}: {src}"));
    let report = proof_obligations(&module).unwrap();
    let count = |status| {
        report
            .obligations
            .iter()
            .filter(|o| o.status == status)
            .count()
    };
    assert_eq!(
        (
            report.counts.proven,
            report.counts.violated,
            report.counts.unknown
        ),
        (count(Proven), count(Violated), count(Unknown))
    );
    report
}

fn has(src: &str, status: ProofStatus, goal: impl Fn(&Predicate) -> bool) {
    let r = prove(src);
    assert!(
        r.obligations
            .iter()
            .any(|o| o.status == status && goal(&o.predicate)),
        "{src}: {r:#?}"
    );
}

#[test]
fn guarded_access_has_a_machine_readable_bound_while_no_finding_is_not_a_proof() {
    let guarded = "int get(int i) { int a[4]={0}; if (i<0 || i>=4) return 0; return a[i]; }";
    let r = prove(guarded);
    assert_eq!((r.counts.violated, r.counts.unknown), (0, 0));
    let access = r
        .obligations
        .iter()
        .find(|o| {
            matches!(
                o.predicate,
                Predicate::InBounds {
                    offset: Term::Affine {
                        lower: 0,
                        upper: 3,
                        ..
                    },
                    length: Term::Constant { value: 4 },
                    allow_one_past: false,
                    offset_minus_length_max: Some(-1),
                    ..
                }
            )
        })
        .unwrap();
    assert_eq!(
        &guarded[access.span.start_byte..access.span.end_byte],
        "a[i]"
    );
    let src = "int get(int i){int a[4]={0}; return a[i];}";
    assert!(check_ownership(&lower_c(src).unwrap())
        .unwrap()
        .diagnostics
        .is_empty());
    has(src, Unknown, |p| {
        matches!(
            p,
            Predicate::InBounds {
                allow_one_past: false,
                ..
            }
        )
    });
    has(
        "int f(int i){ int a[4]={0}; if(i>=0 && i<=4)return a[i]; return 0; }",
        Unknown,
        |p| {
            matches!(
                p,
                Predicate::InBounds {
                    allow_one_past: false,
                    ..
                }
            )
        },
    );
}

#[test]
fn distinct_relative_origins_do_not_certify_zero_distance_or_a_base_pointer() {
    for source in [
        "int get(int *p,int *q){int a[2]={0};return a[q-p];}int f(void){int x[2];return get(x,x+2);}",
        "int *pick(int *p,int *q,int c){if(c)return p;return q;}int f(void){int x[2]={0};int *t=pick(x,x+2,0);return *t;}",
    ] {
        has(source, Unknown, |p| matches!(p,Predicate::InBounds { allow_one_past:false, .. }));
    }
    has(
        "int f(int *p){int a[2]={0};return a[(p+1)-p];}",
        Proven,
        |p| {
            matches!(
                p,
                Predicate::InBounds {
                    offset: Term::Constant { value: 1 },
                    allow_one_past: false,
                    ..
                }
            )
        },
    );
}

#[test]
fn one_past_formation_and_dereference_have_different_conditions() {
    let r = prove("int f(void){ int a[4]={0}; int *p=a+4; return *p; }");
    let bounds: Vec<_> = r
        .obligations
        .iter()
        .filter_map(|o| match o.predicate {
            Predicate::InBounds { allow_one_past, .. } => Some((allow_one_past, o.status)),
            _ => None,
        })
        .collect();
    assert_eq!(bounds, [(true, Proven), (false, Violated)]);
    has(
        "int f(void){ int a[2]; int b[2]; return a-b; }",
        Violated,
        |p| matches!(p, Predicate::SameObject { .. }),
    );
}

#[test]
fn relations_and_loop_invariants_are_taken_from_reachable_fixed_points() {
    let src="int f(int n,int i){ if(n<1 || n>100)return 0; int *p=calloc(n,4); if(!p)return 0; int x=0; if(i>=0 && i<n)x=p[i]; free(p); return x; }";
    has(src, Proven, |p| {
        matches!(
            p,
            Predicate::InBounds {
                allow_one_past: false,
                offset_minus_length_max: Some(-1),
                length: Term::Affine { .. },
                ..
            }
        )
    });
    let r = prove(
        "int f(void){int a[4];int i=0;while(i<4){a[i]=i;i++;}if(i!=4)return a[9];return a[3];}",
    );
    assert_eq!((r.counts.violated, r.counts.unknown), (0, 0), "{r:#?}");
    let reads = r
        .obligations
        .iter()
        .filter(|o| {
            matches!(
                o.predicate,
                Predicate::InBounds {
                    allow_one_past: false,
                    ..
                }
            )
        })
        .count();
    assert_eq!(
        reads, 2,
        "one write and one read, no transient iterations or dead branch"
    );
}

#[test]
fn initialization_distinguishes_never_written_and_partial_paths() {
    for (src, status) in [
        ("int f(void){int x;return x;}", Violated),
        ("int f(int c){int x;if(c)x=2;return x;}", Unknown),
        ("int f(int c){int x;if(c)x=2;else x=3;return x;}", Proven),
    ] {
        let r = prove(src);
        let last = r
            .obligations
            .iter()
            .max_by_key(|o| o.span.start_byte)
            .unwrap();
        assert!(matches!(last.predicate, Predicate::Initialized { .. }));
        assert_eq!(last.status, status, "{r:#?}");
    }
    has(
        "int f(void){int *p=malloc(4);if(!p)return 0;int x=*p;free(p);return x;}",
        Violated,
        |p| {
            matches!(
                p,
                Predicate::Initialized {
                    object: Object::Heap { .. },
                    ..
                }
            )
        },
    );
}

#[test]
fn lifetimes_aliases_and_missing_caller_contracts_are_explicit() {
    has("int f(void){int *p=0;return *p;}", Violated, |p| {
        matches!(p, Predicate::NonNull { .. })
    });
    has("int f(int *p){if(!p)return 0;return *p;}", Unknown, |p| {
        matches!(
            p,
            Predicate::InBounds {
                object: Object::Caller { .. },
                length: Term::Unknown,
                ..
            }
        )
    });
    has(
        "int f(void){int *p;{int x=1;p=&x;}return *p;}",
        Violated,
        |p| {
            matches!(
                p,
                Predicate::Live {
                    object: Object::Expired { .. }
                }
            )
        },
    );
    has("int *f(int x){return &x;}", Violated, |p| {
        matches!(p, Predicate::OutlivesReturn { .. })
    });
    has("int f(int x){int *p=&x;x=2;return *p;}", Violated, |p| {
        matches!(p, Predicate::CompatibleBorrow { write: true, .. })
    });
    has(
        "int f(int x){int *p=&x;int *q=p;return *p+*q;}",
        Proven,
        |p| matches!(p, Predicate::CompatibleBorrow { write: false, .. }),
    );
}

#[test]
fn interprocedural_initialization_distinguishes_cells_and_original_reads() {
    let report = prove(
        "int adjacent(int *p){p[0]=1;return p[1];} int f(void){int a[2];return adjacent(a);}",
    );
    assert!(report.obligations.iter().any(|g| g.function == "f"
        && matches!(
            g.predicate,
            Predicate::Initialized {
                offset: Term::Unknown,
                ..
            }
        )));
    let report =
        prove("int same(int *p){p[0]=1;return p[0];} int f(void){int a[2];return same(a);}");
    assert!(!report
        .obligations
        .iter()
        .any(|g| g.function == "f" && matches!(g.predicate, Predicate::Initialized { .. })));
}

#[test]
fn heap_obligations_follow_releases_resizes_and_returns() {
    has("void f(int n){int *p=malloc(n);free(p);}", Unknown, |p| {
        matches!(p, Predicate::AllocationSize { .. })
    });
    has(
        "void f(void){int n=0;int *p=malloc(n);free(p);}",
        Violated,
        |p| matches!(p, Predicate::AllocationSize { .. }),
    );
    has("void f(void){int *p=malloc(4);}", Violated, |p| {
        matches!(p, Predicate::ReleasedOrTransferred { .. })
    });
    has(
        "void f(int c){int *p=malloc(4);if(c)free(p);}",
        Unknown,
        |p| matches!(p, Predicate::ReleasedOrTransferred { .. }),
    );
    has("int *f(void){return malloc(4);}", Proven, |p| {
        matches!(p, Predicate::ReleasedOrTransferred { .. })
    });
    has("void f(int x){free(&x);}", Violated, |p| {
        matches!(p, Predicate::ValidRelease { .. })
    });
    has(
        "void f(void){int *p=malloc(4);if(!p)return;free(p);free(p);}",
        Violated,
        |p| matches!(p, Predicate::ValidRelease { .. }),
    );
    let resize=prove("void f(void){int *p=malloc(4);if(!p)return;int *q=realloc(p,8);if(!q){free(p);return;}free(q);}");
    assert_eq!(
        (resize.counts.violated, resize.counts.unknown),
        (0, 0),
        "{resize:#?}"
    );
}

#[test]
fn proof_cli_gates_unknowns_and_rejects_partial_or_ambiguous_reports() {
    let run = |flags: &[&str], src: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_foxguard"))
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
    };
    let safe = "int f(int x){int *p=&x;return *p;}";
    let valid = run(&["--prove"], safe);
    assert_eq!(
        valid.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&valid.stderr)
    );
    assert_eq!(valid.stdout, run(&["--prove"], safe).stdout);
    let unknown = run(&["--prove"], "int f(int i){int a[3]={0};return a[i];}");
    assert_eq!(unknown.status.code(), Some(1));
    let json: serde_json::Value = serde_json::from_slice(&unknown.stdout).unwrap();
    assert_eq!(json["counts"]["violated"], 0);
    assert!(json["obligations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|o| o["status"] == "unknown"
            && o["predicate"]["kind"] == "inBounds"
            && o["predicate"]["allowOnePast"] == false));
    let bad = run(&["--prove"], "int f(void){int x;return x;}");
    assert_eq!(bad.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bad.stdout).unwrap()["counts"]["violated"],
        1
    );
    for failure in [
        run(&["--prove"], "void f(void){unknown();}"),
        run(&["--prove", "--check"], ""),
    ] {
        assert_eq!(failure.status.code(), Some(2));
        assert!(failure.stdout.is_empty());
    }
}
