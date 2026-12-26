//! Ownership policy for the C subset. An `int` owns its storage; an `int *`
//! is a copyable loan, not a move. Pointer parameters name caller-owned slots.
//! Forward provenance and initialization meet backward loan demand at accesses.

mod flow;
mod loans;
mod memory;
pub mod proof;
mod symbolic;
use memory::{merge_num, Num, Region};
use symbolic::{Facts, Interval};

use super::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnershipReport<'s> {
    pub schema_version: u32,
    pub functions_checked: usize,
    pub diagnostics: Vec<OwnershipDiagnostic<'s>>,
}

#[derive(Debug, Serialize)]
pub struct OwnershipDiagnostic<'s> {
    pub function: &'s str,
    pub code: OwnershipCode,
    pub message: String,
    pub span: Span,
    /// Related declaration, allocation site, or exit where ownership is lost.
    pub related: Option<Span>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum OwnershipCode {
    UninitializedRead,
    ExpiredBorrow,
    EscapingBorrow,
    BorrowConflict,
    NullDereference,
    HeapLeak,
    InvalidFree,
    DoubleFree,
    UseAfterFree,
    OutOfBounds,
    PossibleOutOfBounds,
    InvalidSize,
    InvalidPointerDifference,
}

// Local and parameter indices belong to the current function. A pointer
// parameter may be null: keep that alternative separate so a callee guard
// can remove it without losing the non-null argument's provenance.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", content = "parameter", rename_all = "camelCase")]
enum Target {
    Local(usize),
    Argument(usize),
    NullArgument(usize),
    Null,
    Expired(usize),
    InvalidReturn,
    Heap(usize),
    Failed(usize),
    Retired,
    /// Summary-only result. A call instantiates this at its own site.
    Fresh,
}

type Targets = BTreeSet<Target>;

impl Target {
    fn is_null(self) -> bool {
        matches!(self, Self::Null | Self::NullArgument(_) | Self::Failed(_))
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct Effect {
    /// Reads the original contents before a guaranteed write.
    read: bool,
    write: bool,
    /// Writes on every returning path, not merely on some path.
    initializes: bool,
    /// A null argument can reach a dereference without a guard.
    requires_nonnull: bool,
    /// A conditional release invalidates aliases but may leave a leak.
    may_free: bool,
    consumes: bool,
    offset: Option<Num>,
    release_offset: Option<Num>,
}

impl Effect {
    const READ: Self = Self {
        read: true,
        write: false,
        initializes: false,
        requires_nonnull: true,
        may_free: false,
        consumes: false,
        offset: Some(Num::ZERO),
        release_offset: None,
    };
    const WRITE: Self = Self {
        read: false,
        write: true,
        initializes: true,
        requires_nonnull: true,
        may_free: false,
        consumes: false,
        offset: Some(Num::ZERO),
        release_offset: None,
    };
}

#[derive(Default, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct Summary {
    params: Vec<Effect>,
    returned: Targets,
    region: Option<Region>,
    result_offset: Option<Num>,
    /// Returning realloc's result transfers the success/failure split too.
    resize_from: Option<usize>,
}

impl Summary {
    fn new(f: &Function<'_>) -> Self {
        Self {
            params: vec![Effect::default(); f.parameter_count],
            ..Self::default()
        }
    }
}

/// Analyze a module produced by [`lower_c`]. The report is separate from the
/// FIR wire format and from normal scan findings. A budget error is never a
/// successful empty report.
pub fn check_ownership<'s>(module: &Module<'s>) -> Result<OwnershipReport<'s>, Diagnostic> {
    let mut diagnostics = Vec::new();
    analyze(module, Output::Diagnostics(&mut diagnostics))?;
    diagnostics.sort_by_key(|d| d.span.start_byte);
    Ok(OwnershipReport {
        schema_version: 1,
        functions_checked: module.functions.len(),
        diagnostics,
    })
}

enum Output<'a, 's> {
    Diagnostics(&'a mut Vec<OwnershipDiagnostic<'s>>),
    Proof(
        &'a mut proof::ProofReport<'s>,
        Option<&'a mut Vec<Vec<Option<proof::EntryFacts>>>>,
    ),
}

fn analyze<'s>(
    module: &Module<'s>,
    mut output: Output<'_, 's>,
) -> Result<Vec<Summary>, Diagnostic> {
    let mut summaries = Vec::with_capacity(module.functions.len());
    for (index, function) in module.functions.iter().enumerate() {
        // FIR permits calls only to earlier definitions and to self. Close
        // recursive effects without inlining or recursing on the Rust stack.
        let recursive = function.blocks.iter().flat_map(|b| &b.instructions).any(|i| {
            matches!(&i.action, Action::Eval { expr: Expr::Call { function, .. }, .. } if function.0 == index)
        });
        summaries.push(Summary::new(function));
        let mut budget = Budget(8_000_000);
        let graph = loop {
            let (graph, mut next) = flow::solve(
                function,
                &summaries,
                &mut budget,
                matches!(output, Output::Proof(..)),
            )?;
            if recursive {
                let prev = &summaries[index];
                // Keep the may facts monotone. Do not assume a recursive
                // invocation initializes storage to justify its own contract.
                for (p, old) in next.params.iter_mut().zip(&prev.params) {
                    p.read |= old.read;
                    p.write |= old.write;
                    p.requires_nonnull |= old.requires_nonnull;
                    p.may_free |= old.may_free;
                    if let Some(n) = old.offset {
                        merge_num(&mut p.offset, n);
                    }
                    if let Some(n) = old.release_offset {
                        merge_num(&mut p.release_offset, n);
                    }
                    p.consumes = false;
                    p.initializes = false;
                }
                next.returned.extend(&prev.returned);
                if let Some(n) = prev.result_offset {
                    merge_num(&mut next.result_offset, n);
                }
                if let Some(region) = &prev.region {
                    next.region
                        .get_or_insert_with(|| region.clone())
                        .join(region);
                }
                if next == *prev {
                    break graph;
                }
            }
            summaries[index] = next;
            if !recursive {
                break graph;
            }
        };
        let loans = loans::solve(function, &graph, &summaries, &mut budget)?;
        // Report only after both fixed points: transient worklist states
        // must not become findings or duplicate a loop diagnostic.
        flow::diagnose(
            function,
            &graph,
            &loans,
            &summaries,
            &mut output,
            &mut budget,
        )?;
    }
    Ok(summaries)
}

// Bound work from CFG fan-out, alias sets and recursive fixed points. The
// frontend's byte cap alone doesn't bound the size of a dataflow problem.
struct Budget(usize);
impl Budget {
    fn charge(&mut self, span: Span, cost: usize) -> Result<(), Diagnostic> {
        self.0 = self.0.checked_sub(cost).ok_or_else(|| Diagnostic {
            span,
            message: "ownership analysis exceeded its dataflow budget".into(),
        })?;
        Ok(())
    }
}

fn expr(block: &Block, value: ValueId) -> &Expr {
    let Action::Eval { expr, .. } = &block.instructions[value.0].action else {
        unreachable!("FIR values refer to Eval instructions")
    };
    expr
}

fn holder(block: &Block, value: ValueId) -> Option<usize> {
    match expr(block, value) {
        Expr::Read {
            place: Place::Local(id),
        } => Some(id.0),
        Expr::Offset { base, .. } => holder(block, *base),
        _ => None,
    }
}
