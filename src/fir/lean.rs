//! Replay the CFG and check the arithmetic consequences of validated facts.
//! Only typed IDs and numbers enter proof templates; names stay in JSON.
use super::{Action, LeanInput, Predicate, ProofStatus, Term, Type};
use crate::engine::process::{wait_with_output_timeout, TimedOutput};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::io;
use std::process::{Command, Stdio};
use std::time::Duration;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LeanReport {
    /// None when there were no eligible goals to check.
    pub version: Option<String>,
    pub verified: Vec<VerifiedGoal>,
    /// Obligation indices covered by the concrete `memory_sound` theorem.
    pub memory: Vec<usize>,
    pub unknown: usize,
    /// Callee function IDs whose contracts must hold on all reachable calls.
    pub summaries: BTreeSet<usize>,
    /// Self-contained, replayable Lean source. Equal claims share one theorem.
    pub certificate: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct VerifiedGoal {
    /// Index in ProofReport::obligations, including for verified violations.
    pub obligation: usize,
    /// Theorem `goal_N` in the certificate.
    pub theorem: usize,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct Interval(i128, i128);

impl Interval {
    fn of(term: Term) -> io::Result<Self> {
        match term {
            Term::Constant { value } => Ok(Self(value.into(), value.into())),
            Term::Interval { lower, upper } | Term::Affine { lower, upper, .. } => {
                Ok(Self(lower.into(), upper.into()))
            }
            Term::Unknown => Err(io::Error::other("decided FIR claim lacks a numeric range")),
        }
    }
}

impl fmt::Display for Interval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "⟨{}, {}⟩", self.0, self.1)
    }
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
enum Claim {
    Allocation {
        bytes: Interval,
        limits: Interval,
    },
    Bounds {
        index: Interval,
        length: Interval,
        difference: Interval,
        one_past: bool,
    },
}

impl Claim {
    fn from_predicate(predicate: &Predicate) -> io::Result<Option<Self>> {
        Ok(Some(match *predicate {
            Predicate::AllocationSize {
                bytes,
                minimum,
                maximum,
            } => Self::Allocation {
                bytes: Interval::of(bytes)?,
                limits: Interval(minimum.into(), maximum.into()),
            },
            Predicate::InBounds {
                offset,
                length,
                allow_one_past,
                offset_minus_length_max,
                length_minus_offset_max,
                ..
            } => {
                let (Some(upper), Some(reverse)) =
                    (offset_minus_length_max, length_minus_offset_max)
                else {
                    return Err(io::Error::other(
                        "decided FIR bound lacks difference constraints",
                    ));
                };
                Self::Bounds {
                    index: Interval::of(offset)?,
                    length: Interval::of(length)?,
                    // Negate after widening: -i64::MIN is a valid Lean Int.
                    difference: Interval(-i128::from(reverse), upper.into()),
                    one_past: allow_one_past,
                }
            }
            _ => return Ok(None),
        }))
    }

    fn emit(&self, source: &mut String, id: usize, safe: bool) {
        match self {
            Self::Allocation { bytes, limits } => writeln!(source,
                "theorem goal_{id} : allocation {bytes} {limits} {safe} := by apply certifyAllocation <;> decide"),
            Self::Bounds { index, length, difference, one_past } => writeln!(source,
                "theorem goal_{id} : bounds {index} {length} {difference} {one_past} {safe} := by apply certifyBounds <;> decide"),
        }.expect("writing a string cannot fail");
    }
}

// Bundle the same modules used by the stand-alone FIR interpreter and
// symbolic proofs. The certificate can be replayed with just a stock Lean.
fn prelude() -> String {
    let mut source = String::from("import Lean\n");
    for module in [
        include_str!("Certificate.lean"),
        include_str!("Semantics.lean"),
        include_str!("Soundness.lean"),
        include_str!("Arithmetic.lean"),
        include_str!("Symbolic.lean"),
        include_str!("Decode.lean"),
        include_str!("Contracts.lean"),
        include_str!("Validate.lean"),
        include_str!("SummaryProof.lean"),
        include_str!("MemoryProof.lean"),
        include_str!("MemoryMarks.lean"),
        include_str!("Kernel.lean"),
    ] {
        for line in module.lines().skip_while(|l| l.starts_with("import ")) {
            source.push_str(line);
            source.push('\n');
        }
    }
    source
}

// A numerically smaller target is not necessarily a loop: short-circuit
// lowering can emit the destination before the right-hand operand.
fn loop_headers(f: &super::Function<'_>) -> BTreeSet<usize> {
    let mut color = vec![0u8; f.blocks.len()];
    let mut stack = vec![(0, false)];
    let mut headers = BTreeSet::new();
    while let Some((b, exiting)) = stack.pop() {
        if exiting {
            color[b] = 2;
        } else if color[b] == 1 {
            headers.insert(b);
        } else if color[b] == 0 {
            color[b] = 1;
            stack.push((b, true));
            stack.extend(
                f.blocks[b]
                    .terminator
                    .edge
                    .successors()
                    .map(|d| (d.0, false)),
            );
        }
    }
    headers
}

// Cutpoints are guesses, never assumptions. For stack loops generalize the
// cell functions, retaining scalar ranges and array initialization.
// Both the first visit and each back edge must construct the same witness.
fn emit_acceptance(out: &mut String, input: &LeanInput<'_, '_>) {
    out.push_str(
        "abbrev checkedSubject := bundle.2
set_option maxHeartbeats 8000000 in
set_option maxRecDepth 4096 in
def accepted : Acceptance checkedSubject.1 checkedSubject.2 := by
  let cut : Machine → Prop := fun s =>
",
    );
    let mut patterns = Vec::new();
    let mut stops = String::new();
    for (fid, f) in input.program.functions.iter().enumerate() {
        for b in loop_headers(f) {
            let Some(facts) = &input.entries[fid][b] else {
                continue;
            };
            let mut order: Vec<_> = (0..f.parameter_count).collect();
            let mut initialized = BTreeSet::new();
            for block in &f.blocks[..b] {
                for inst in &block.instructions {
                    match inst.action {
                        Action::Live { local } => order.push(local.0),
                        Action::InitArray { local, .. } => {
                            initialized.insert(local.0);
                        }
                        _ => {}
                    }
                }
            }
            let mut slots = vec!["none".to_string(); f.locals.len()];
            let mut mem = Vec::new();
            let mut names = vec!["ds".to_string()];
            let mut conditions = Vec::new();
            for (obj, &i) in order.iter().enumerate() {
                let (ty, n) = match f.locals[i].ty {
                    Type::IntArray { length } => ("int", length),
                    Type::Int => ("int", 1),
                    Type::IntPtr => ("ptr", 1),
                    Type::Void => ("void", 1),
                };
                slots[i] = format!("some {obj}");
                names.push(format!("c{obj}"));
                mem.push(format!("some ⟨false,.{ty},{n},c{obj}⟩"));
                if let Some((_, term)) = facts.scalars.iter().find(|(slot, _)| *slot == i) {
                    if let Ok(Interval(lo, hi)) = Interval::of(*term) {
                        conditions.push((obj, lo, hi));
                    }
                }
            }
            writeln!(
                out,
                "    (∃ {}, s = ⟨#[{}], ⟨{fid},{b},#[{}],#[],[],none⟩, [], ds⟩ ∧",
                names.join(" "),
                mem.join(","),
                slots.join(",")
            )
            .unwrap();
            let eq = names.len();
            let mut witnesses = vec!["_"; eq];
            witnesses.push("rfl");
            for (i, lo, hi) in conditions {
                writeln!(
                    out,
                    "      (∃ x : Int, c{i} 0 = some (.int x) ∧ {lo} ≤ x ∧ x ≤ {hi}) ∧"
                )
                .unwrap();
                names.push(format!("⟨x{i},e{i},l{i},u{i}⟩"));
                witnesses.push("by simp [*] <;> omega");
            }
            for (obj, slot) in order.iter().enumerate() {
                if initialized.contains(slot) {
                    writeln!(out, "      (∀ k, (c{obj} k).isSome = true) ∧").unwrap();
                    names.push(format!("init{obj}"));
                    witnesses
                        .push("by intro k; first | rfl | (split <;> first | rfl | solve_by_elim)");
                }
            }
            out.push_str("      True) ∨\n");
            names.insert(eq, "rfl".into());
            names.push("_".into());
            witnesses.push("True.intro");
            patterns.push(format!("⟨{}⟩", names.join(",")));
            writeln!(
                stops,
                "      | (apply Segment.stop; unfold cut; {}left; exact ⟨{}⟩)",
                "right; ".repeat(patterns.len() - 1),
                witnesses.join(",")
            )
            .unwrap();
        }
    }
    out.push_str("    False\n  refine ⟨cut, ?_, ?_⟩\n");
    let drive = format!("    all_goals repeat' first\n{stops}      | fir_step\n");
    if patterns.is_empty() {
        out.push_str("  · intro s h; exact False.elim h\n");
    } else {
        writeln!(
            out,
            "  · intro s h; unfold cut at h; rcases h with {} | ⟨⟩",
            patterns.join(" | ")
        )
        .unwrap();
        out.push_str("    all_goals unfold checkedSubject bundle\n");
        out.push_str(&drive);
    }
    out.push_str(
        "  · intro fn args choices s h
    have n := entry_bounds h
    unfold checkedSubject bundle at *
    simp at n
    obtain ⟨xs⟩ := args
",
    );
    let enter_drive = drive.replace('\n', "\n  ");
    for f in &input.program.functions {
        out.push_str("    rcases fn with _ | fn\n    ·\n");
        for i in 0..f.parameter_count {
            writeln!(out, "      rcases xs with _ | ⟨a{i},xs⟩\n      · fir_enter").unwrap();
        }
        out.push_str("      rcases xs with _ | ⟨_,_⟩\n      case cons => fir_enter\n");
        for i in 0..f.parameter_count {
            writeln!(out, "      all_goals cases a{i}").unwrap();
            // Discard malformed prefixes before splitting the next argument.
            if i + 1 < f.parameter_count {
                out.push_str("      all_goals try (solve | fir_start h)\n");
            }
        }
        out.push_str("      all_goals fir_start h\n");
        writeln!(out, "  {}", enter_drive.trim_end()).unwrap();
    }
    out.push_str(
        "    omega

theorem verified_execution {fn : Nat} {args : Array Value} {ds : List Bool} {s t : Machine}
    (entry : enter checkedSubject.1 fn args #[] [] ds = .ok s)
    (reach : Reaches checkedSubject.1 s (.running t)) :
    holds checkedSubject.1 checkedSubject.2 t :=
  validator_sound accepted entry reach

theorem verified_summaries {fn : Nat} {args : Array Value} {ds : List Bool} {s t : Machine}
    (entry : enter checkedSubject.1 fn args #[] [] ds = .ok s)
    (reach : Reaches checkedSubject.1 s (.running t)) :
    summaryHolds checkedSubject.1 checkedSubject.2.contracts t :=
  summary_sound accepted entry reach
",
    );
}

/// Check numeric, memory and call contracts against the concrete FIR.
/// Unknown obligations are never counted as verified.
/// Return no partial verification on rejection, timeout or I/O error.
pub fn verify_lean(input: &LeanInput<'_, '_>) -> io::Result<LeanReport> {
    let report = &input.report;
    let mut result = LeanReport {
        version: None,
        verified: Vec::new(),
        memory: Vec::new(),
        unknown: 0,
        summaries: BTreeSet::new(),
        certificate: None,
    };
    let mut unique = BTreeMap::new();
    let mut images = BTreeSet::new();
    for block in input.program.functions.iter().flat_map(|f| &f.blocks) {
        for inst in &block.instructions {
            if let Action::Eval {
                expr: super::Expr::Call { function, .. },
                ..
            } = &inst.action
            {
                result.summaries.insert(function.0);
            }
        }
    }
    if !result.summaries.is_empty() {
        result.certificate = Some(prelude());
    }
    for (obligation, goal) in report.obligations.iter().enumerate() {
        let safe = match goal.status {
            ProofStatus::Proven => true,
            ProofStatus::Violated => false,
            ProofStatus::Unknown => {
                result.unknown += 1;
                continue;
            }
        };
        let Some(claim) = Claim::from_predicate(&goal.predicate)? else {
            result.certificate.get_or_insert_with(prelude);
            result.memory.push(obligation);
            continue;
        };
        // Two claims can use the same result interval but derive it from
        // different inputs. Validate each image before deduplicating goals.
        let mut check_image = |term: Term| {
            if let Term::Affine {
                coefficient,
                bias,
                input_lower,
                input_upper,
                lower,
                upper,
                ..
            } = term
            {
                let input = Interval(input_lower.into(), input_upper.into());
                let output = Interval(lower.into(), upper.into());
                if images.insert((input, output, coefficient, bias)) {
                    let source = result.certificate.get_or_insert_with(prelude);
                    writeln!(source, "theorem image_{} : affineRange {input} {output} ({coefficient}) ({bias}) := by apply certifyAffine <;> decide", images.len()).unwrap();
                }
            }
        };
        match goal.predicate {
            Predicate::AllocationSize { bytes, .. } => check_image(bytes),
            Predicate::InBounds { offset, length, .. } => {
                check_image(offset);
                check_image(length);
            }
            _ => unreachable!("only arithmetic predicates produce claims"),
        }
        let id = unique.len();
        let theorem = *unique
            .entry((claim, safe))
            .or_insert_with_key(|(claim, safe)| {
                let source = result.certificate.get_or_insert_with(prelude);
                claim.emit(source, id, *safe);
                id
            });
        result.verified.push(VerifiedGoal {
            obligation,
            theorem,
        });
    }
    if let Some(source) = &mut result.certificate {
        // Only delimiters need escaping: JSON has already escaped all control
        // characters. Never treat identifiers or diagnostics as Lean syntax.
        let data = serde_json::to_string(input)?;
        source.push_str("open Foxguard.FIR Foxguard.FIR.Kernel\n");
        source.push_str("def bundle : String × Program × Marks := firSubject% \"");
        for c in data.chars() {
            if matches!(c, '\\' | '"') {
                source.push('\\');
            }
            source.push(c);
        }
        source.push_str("\"\n");
        emit_acceptance(source, input);
        source.push_str("#eval replayChecked bundle.1 #[\n");
        for goal in &result.verified {
            let kind = match report.obligations[goal.obligation].predicate {
                Predicate::InBounds { .. } => "bound",
                Predicate::AllocationSize { .. } => "size",
                _ => unreachable!("only arithmetic predicates produce claims"),
            };
            writeln!(
                source,
                "  ({}, .{kind} goal_{}),",
                goal.obligation, goal.theorem
            )
            .unwrap();
        }
        writeln!(
            source,
            "] #{:?} #{} checkedSubject.1 checkedSubject.2 accepted",
            result.memory,
            serde_json::to_string(&result.summaries)?
        )
        .unwrap();
        let count = unique.len() + result.memory.len() + result.summaries.len();
        // Require positive acknowledgement in addition to a successful exit.
        writeln!(
            source,
            "#eval IO.println (\"foxguard:{}:\" ++ Lean.versionString)",
            count
        )
        .unwrap();
        result.version = Some(replay(source, count)?);
    }
    Ok(result)
}

fn replay(source: &str, count: usize) -> io::Result<String> {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("Certificate.lean"), source)?;
    // Never let an analyzed project's Lean modules or elan toolchain file
    // influence a replay. Only the stock Lean distribution is required.
    let child = Command::new("lean")
        .current_dir(dir.path())
        .env_remove("LEAN_PATH")
        .env_remove("LEAN_SRC_PATH")
        .env_remove("LEAN_SYSROOT")
        .args(["-j1", "-DwarningAsError=true", "Certificate.lean"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("cannot run Lean 4 (install lean on PATH): {e}"),
            )
        })?;
    let output = match wait_with_output_timeout(child, Duration::from_secs(30))? {
        TimedOutput::Finished(out) => out,
        TimedOutput::TimedOut { .. } => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Lean verification exceeded 30 seconds",
            ))
        }
    };
    if !output.status.success() {
        let preview = |s: &[u8]| String::from_utf8_lossy(&s[..s.len().min(2048)]).into_owned();
        return Err(io::Error::other(format!(
            "Lean rejected the certificate ({}): {}{}",
            output.status,
            preview(&output.stdout),
            preview(&output.stderr)
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let version = stdout
        .trim()
        .strip_prefix(&format!("foxguard:{count}:"))
        .filter(|v| v.starts_with("4.") && !v.contains('\n'))
        .ok_or_else(|| io::Error::other("Lean 4 did not acknowledge the complete certificate"))?;
    Ok(version.to_owned())
}
