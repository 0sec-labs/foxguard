//! Foxguard Intermediate Representation. A module owns its control-flow graph
//! and borrows symbol names from one source buffer. No parser nodes escape.
//! This is a representation of operations, not a safety verdict.

mod c;
mod lean;
mod ownership;
pub use c::lower_c;
pub use lean::{verify_lean, LeanReport, VerifiedGoal};
pub use ownership::proof::{
    lean_input, proof_obligations, LeanInput, Object, Obligation, Predicate, ProofCounts,
    ProofReport, ProofStatus, Term,
};
pub use ownership::{check_ownership, OwnershipCode, OwnershipDiagnostic, OwnershipReport};

use serde::Serialize;

pub const SCHEMA_VERSION: u32 = 3;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Module<'s> {
    pub schema_version: u32,
    pub functions: Vec<Function<'s>>,
}

/// Half-open UTF-8 byte range; line and byte column are one-based.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Span {
    pub start_byte: usize,
    pub end_byte: usize,
    pub line: usize,
    pub column: usize,
}

#[derive(Debug, Serialize)]
pub struct Diagnostic {
    pub span: Span,
    pub message: String,
}

impl std::fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}: {}",
            self.span.line, self.span.column, self.message
        )
    }
}

impl std::error::Error for Diagnostic {}

// IDs are dense indices into the enclosing module, function or block. Keep
// them distinct in Rust even though their wire representation is a number.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct FunctionId(pub usize);
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct LocalId(pub usize);
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct BlockId(pub usize);
/// Index of an Eval instruction in this block. Values never cross edges;
/// mutable locals carry state through joins and loop back edges.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct ValueId(pub usize);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Type {
    Int,
    IntPtr,
    IntArray { length: u32 },
    Void,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Function<'s> {
    pub name: &'s str,
    pub span: Span,
    pub return_type: Type,
    /// The first `parameter_count` locals are live on entry.
    pub parameter_count: usize,
    pub locals: Vec<Local<'s>>,
    /// Entry is block zero. Every block ends in exactly one terminator.
    pub blocks: Vec<Block>,
}

#[derive(Debug, Serialize)]
pub struct Local<'s> {
    pub name: &'s str,
    pub ty: Type,
    pub span: Span,
}

#[derive(Debug, Serialize)]
pub struct Block {
    pub instructions: Vec<Instruction>,
    pub terminator: Terminator,
}

#[derive(Debug, Serialize)]
pub struct Instruction {
    pub span: Span,
    #[serde(flatten)]
    pub action: Action,
}

#[derive(Debug, Serialize)]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum Action {
    Live {
        local: LocalId,
    },
    Dead {
        local: LocalId,
    },
    Eval {
        ty: Type,
        expr: Expr,
    },
    Store {
        place: Place,
        value: ValueId,
    },
    /// Omitted elements of a C initializer list are zero-initialized.
    InitArray {
        local: LocalId,
        values: Vec<ValueId>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Place {
    Local(LocalId),
    Indirect(ValueId),
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Expr {
    Int {
        value: i32,
    },
    Null,
    /// Byte sizes are block-local values. Pointer offsets count ints.
    Allocate {
        bytes: ValueId,
        zeroed: bool,
    },
    Reallocate {
        pointer: ValueId,
        bytes: ValueId,
    },
    Offset {
        base: ValueId,
        index: ValueId,
        subtract: bool,
    },
    Distance {
        left: ValueId,
        right: ValueId,
    },
    Free {
        pointer: ValueId,
    },
    Read {
        place: Place,
    },
    Address {
        local: LocalId,
    },
    Unary {
        op: Unary,
        operand: ValueId,
    },
    Binary {
        op: Binary,
        left: ValueId,
        right: ValueId,
    },
    Call {
        function: FunctionId,
        args: Vec<ValueId>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Unary {
    Neg,
    Not,
    BitNot,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Binary {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    BitAnd,
    BitOr,
    BitXor,
}

#[derive(Debug, Serialize)]
pub struct Terminator {
    pub span: Span,
    #[serde(flatten)]
    pub edge: Edge,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Edge {
    Jump {
        target: BlockId,
    },
    /// C scalar truth: zero and null take the false edge.
    Branch {
        condition: ValueId,
        yes: BlockId,
        no: BlockId,
    },
    Return {
        value: Option<ValueId>,
    },
}

impl Edge {
    pub fn successors(&self) -> impl Iterator<Item = BlockId> {
        match *self {
            Self::Jump { target } => [Some(target), None],
            Self::Branch { yes, no, .. } => [Some(yes), Some(no)],
            Self::Return { .. } => [None, None],
        }
        .into_iter()
        .flatten()
    }
}
