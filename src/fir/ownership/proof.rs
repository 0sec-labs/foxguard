//! Versioned proof goals for reachable FIR operations. These are abstract
//! interpretation results, not certificates checked by a theorem prover.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ProofStatus {
    Proven,
    Violated,
    Unknown,
}

#[derive(Debug, Default, Serialize)]
pub struct ProofCounts {
    pub proven: usize,
    pub violated: usize,
    pub unknown: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProofReport<'s> {
    pub schema_version: u32,
    pub fir_schema_version: u32,
    pub functions_checked: usize,
    pub counts: ProofCounts,
    pub obligations: Vec<Obligation<'s>>,
}

#[derive(Debug, Serialize)]
pub struct Obligation<'s> {
    pub function: &'s str,
    pub block: BlockId,
    /// Zero-based instruction index, or null for a terminator.
    pub instruction: Option<usize>,
    pub span: Span,
    pub predicate: Predicate,
    pub status: ProofStatus,
    pub reason: &'static str,
}

/// Local IDs are function-relative. Heap sites use the byte offset of the
/// allocation or the call instantiating a returned allocation.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Object {
    Local { local: LocalId },
    Caller { parameter: LocalId },
    Heap { site: usize },
    Expired { local: LocalId },
    Null,
    Retired,
    Unknown,
}

/// An affine term references the original value of an integer parameter,
/// never its possibly reassigned local slot. Bounds are inclusive.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Term {
    Constant {
        value: i64,
    },
    Affine {
        parameter: LocalId,
        #[serde(rename = "inputLower")]
        input_lower: i64,
        #[serde(rename = "inputUpper")]
        input_upper: i64,
        coefficient: i64,
        bias: i64,
        lower: i64,
        upper: i64,
    },
    Interval {
        lower: i64,
        upper: i64,
    },
    Unknown,
}

#[derive(Debug, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum Predicate {
    /// minimum <= bytes <= maximum
    AllocationSize {
        bytes: Term,
        minimum: u32,
        maximum: u32,
    },
    NonNull {
        pointer: ValueId,
        may_be_null: bool,
        may_be_non_null: bool,
    },
    /// 0 <= offset < length (<= for pointer formation). The difference
    /// bounds capture correlations absent from independent intervals.
    InBounds {
        object: Object,
        offset: Term,
        length: Term,
        allow_one_past: bool,
        offset_minus_length_max: Option<i64>,
        length_minus_offset_max: Option<i64>,
    },
    Live {
        object: Object,
    },
    Initialized {
        object: Object,
        offset: Term,
    },
    CompatibleBorrow {
        object: Object,
        via: Option<LocalId>,
        competing: LocalId,
        write: bool,
        exclusive: bool,
    },
    CompatibleArguments {
        object: Object,
        argument: usize,
    },
    SameObject {
        left: ValueId,
        right: ValueId,
    },
    /// Null or a live allocation at offset zero.
    ValidRelease {
        object: Object,
        offset: Term,
    },
    OutlivesReturn {
        object: Object,
    },
    ReleasedOrTransferred {
        site: usize,
    },
}

impl From<Target> for Object {
    fn from(target: Target) -> Self {
        match target {
            Target::Local(id) => Self::Local { local: LocalId(id) },
            Target::Argument(id) => Self::Caller {
                parameter: LocalId(id),
            },
            Target::Heap(site) => Self::Heap { site },
            Target::Expired(id) => Self::Expired { local: LocalId(id) },
            Target::Retired | Target::InvalidReturn => Self::Retired,
            Target::Null | Target::NullArgument(_) | Target::Failed(_) => Self::Null,
            Target::Fresh => unreachable!("summary targets are instantiated before replay"),
        }
    }
}

impl Facts {
    pub(super) fn term(&self, number: Num) -> Term {
        let Interval {
            lo: lower,
            hi: upper,
        } = self.range(number);
        match number {
            Num::Const(value) => Term::Constant { value },
            Num::Param(id, coefficient, bias) => Term::Affine {
                parameter: LocalId(id),
                input_lower: self.input(id).lo,
                input_upper: self.input(id).hi,
                coefficient,
                bias,
                lower,
                upper,
            },
            Num::Range(_) => Term::Interval { lower, upper },
            Num::Unknown => Term::Unknown,
        }
    }
}

/// Generate obligations from the same stabilized states as `check_ownership`.
/// The array index identifies each obligation. No partial report on failure.
pub fn proof_obligations<'s>(module: &Module<'s>) -> Result<ProofReport<'s>, Diagnostic> {
    collect(module, None).map(|(report, _)| report)
}

/// Input to translation validation. The CFG and block invariants come from
/// the same analysis as the proposed obligations, not a second solver run.
#[derive(Serialize)]
pub struct LeanInput<'a, 's> {
    pub(in crate::fir) program: &'a Module<'s>,
    pub report: ProofReport<'s>,
    pub(in crate::fir) entries: Vec<Vec<Option<EntryFacts>>>,
    summaries: Vec<Summary>,
}

#[derive(Serialize)]
pub(in crate::fir) struct EntryFacts {
    pub inputs: Vec<(usize, i64, i64)>,
    pub differences: Vec<(usize, usize, i64)>,
    pub excluded: Vec<(usize, i64)>,
    pub scalars: Vec<(usize, Term)>,
    pub pointers: Vec<(usize, Object, Term, Term, bool)>,
}

pub fn lean_input<'a, 's>(module: &'a Module<'s>) -> Result<LeanInput<'a, 's>, Diagnostic> {
    let mut entries = Vec::with_capacity(module.functions.len());
    let (report, summaries) = collect(module, Some(&mut entries))?;
    Ok(LeanInput {
        program: module,
        report,
        entries,
        summaries,
    })
}

fn collect<'s>(
    module: &Module<'s>,
    entries: Option<&mut Vec<Vec<Option<EntryFacts>>>>,
) -> Result<(ProofReport<'s>, Vec<Summary>), Diagnostic> {
    let mut report = ProofReport {
        schema_version: 1,
        fir_schema_version: module.schema_version,
        functions_checked: module.functions.len(),
        counts: ProofCounts::default(),
        obligations: Vec::new(),
    };
    let summaries = analyze(module, Output::Proof(&mut report, entries))?;
    Ok((report, summaries))
}
