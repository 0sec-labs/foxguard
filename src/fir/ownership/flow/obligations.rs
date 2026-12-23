//! Read-only observer of the final dataflow replay. In particular, absence
//! of a diagnostic is never used as evidence that a predicate holds.
use super::*;
use proof::{Object, Obligation, Predicate, ProofReport, ProofStatus, Term};
use ProofStatus::{Proven, Unknown, Violated};

pub(super) struct Emitter<'a, 's> {
    report: &'a mut ProofReport<'s>,
    f: &'a Function<'s>,
    pub block: BlockId,
    pub instruction: Option<usize>,
    overflow: Option<Span>,
}

impl<'a, 's> Emitter<'a, 's> {
    pub fn new(f: &'a Function<'s>, report: &'a mut ProofReport<'s>) -> Self {
        Self {
            report,
            f,
            block: BlockId(0),
            instruction: None,
            overflow: None,
        }
    }

    pub fn finish_block(&self) -> Result<(), Diagnostic> {
        if let Some(span) = self.overflow {
            return Err(Diagnostic {
                span,
                message: "proof obligation limit exceeded".into(),
            });
        }
        Ok(())
    }

    fn emit(
        &mut self,
        span: Span,
        predicate: Predicate,
        status: ProofStatus,
        reason: &'static str,
    ) {
        // Bound expansion when many aliases meet many accesses. An overflow
        // aborts the report, never yielding an apparently complete prefix.
        if self.report.obligations.len() >= 100_000 {
            self.overflow.get_or_insert(span);
            return;
        }
        let counts = &mut self.report.counts;
        match status {
            Proven => counts.proven += 1,
            Violated => counts.violated += 1,
            Unknown => counts.unknown += 1,
        }
        self.report.obligations.push(Obligation {
            function: self.f.name,
            block: self.block,
            instruction: self.instruction,
            span,
            predicate,
            status,
            reason,
        });
    }

    fn candidate(
        &mut self,
        span: Span,
        predicate: Predicate,
        result: (ProofStatus, &'static str),
        certain: bool,
    ) {
        let (status, reason) = result;
        if status == Violated && !certain {
            self.emit(
                span,
                predicate,
                Unknown,
                "invalid for one possible target or path",
            );
        } else {
            self.emit(span, predicate, status, reason);
        }
    }

    pub fn allocation(&mut self, state: &State, size: Num, span: Span) {
        let range = state.facts.range(size);
        let (status, reason) = if range.hi < 4 || range.lo > i64::from(u32::MAX) {
            (Violated, "byte range is outside the allocator domain")
        } else if range.lo >= 4 && range.hi <= i64::from(u32::MAX) {
            (Proven, "byte range fits the allocator domain")
        } else {
            (
                Unknown,
                "byte range is not confined to the allocator domain",
            )
        };
        self.emit(
            span,
            Predicate::AllocationSize {
                bytes: state.facts.term(size),
                minimum: 4,
                maximum: u32::MAX,
            },
            status,
            reason,
        );
    }

    fn bounds(
        &mut self,
        state: &State,
        target: Target,
        at: Num,
        one_past: bool,
        span: Span,
        certain: bool,
    ) {
        let len = match target {
            Target::Local(_) => state.regions.get(&target).map_or(Num::Const(1), |r| r.len),
            Target::Heap(_) => state.regions[&target].len,
            _ => Num::Unknown,
        };
        let facts = &state.facts;
        let known = at != Num::Unknown && len != Num::Unknown;
        let upper = known.then(|| facts.difference(at, len));
        let reverse = known.then(|| facts.difference(len, at));
        let goal = Predicate::InBounds {
            object: target.into(),
            offset: facts.term(at),
            length: facts.term(len),
            allow_one_past: one_past,
            offset_minus_length_max: upper,
            length_minus_offset_max: reverse,
        };
        let range = facts.range(at);
        let result = if len == Num::Unknown {
            (Unknown, "object extent is unavailable")
        } else if range.hi < 0 || reverse.is_some_and(|d| d < i64::from(!one_past)) {
            (Violated, "index is outside the permitted interval")
        } else if range.lo >= 0 && upper.is_some_and(|d| d < i64::from(one_past)) {
            (
                Proven,
                "lower and upper bounds follow from the path constraints",
            )
        } else {
            (Unknown, "path constraints do not establish both bounds")
        };
        self.candidate(span, goal, result, certain);
    }

    pub(super) fn live(&mut self, state: &State, target: Target, span: Span, certain: bool) {
        let result = match target {
            Target::Local(_) => (Proven, "automatic storage is live"),
            Target::Expired(_) | Target::Retired => (Violated, "storage lifetime has ended"),
            Target::InvalidReturn => (Unknown, "invalid return provenance"),
            Target::Argument(_) | Target::Heap(_) => {
                let r = &state.resources[&target];
                if r.released && !r.live {
                    (Violated, "storage has been released")
                } else if r.released || !r.live {
                    (Unknown, "storage is not live on every path")
                } else if matches!(target, Target::Argument(_)) {
                    (Unknown, "caller must supply live storage")
                } else {
                    (Proven, "allocation is live on the non-null path")
                }
            }
            _ => return,
        };
        self.candidate(
            span,
            Predicate::Live {
                object: target.into(),
            },
            result,
            certain,
        );
    }

    pub fn initialized(
        &mut self,
        state: &State,
        target: Target,
        at: Num,
        span: Span,
        certain: bool,
    ) {
        let facts = &state.facts;
        let initialized = if let Some(region) = state.regions.get(&target) {
            region.initialized(at)
                || region.initialized(facts.range(at).number())
                || region.covers_prefix(facts.range(region.len).hi)
        } else {
            matches!(target,Target::Local(id) if !state.uninitialized.contains(&id))
        };
        let result = if initialized {
            (Proven, "definite initialization covers the read")
        } else if state.untouched.contains(&target) {
            (Violated, "storage has not been initialized")
        } else {
            (Unknown, "initialization is not established on every path")
        };
        self.candidate(
            span,
            Predicate::Initialized {
                object: target.into(),
                offset: facts.term(at),
            },
            result,
            certain,
        );
    }

    pub fn indirect(
        &mut self,
        state: &State,
        pointer: ValueId,
        targets: &Targets,
        effect: Effect,
        span: Span,
        formation: bool,
    ) {
        let may_be_null = targets.is_empty() || targets.iter().any(|t| t.is_null());
        let may_be_non_null = targets.is_empty() || targets.iter().any(|t| !t.is_null());
        if effect.requires_nonnull {
            let (status, reason) = if !may_be_null {
                (Proven, "null excluded by provenance or guard")
            } else if !may_be_non_null {
                (Violated, "only null reaches this operation")
            } else {
                (Unknown, "null cannot be excluded")
            };
            self.emit(
                span,
                Predicate::NonNull {
                    pointer,
                    may_be_null,
                    may_be_non_null,
                },
                status,
                reason,
            );
        }
        let Some(offset) = effect.offset else {
            return;
        };
        for &t in targets.iter().filter(|t| !t.is_null()) {
            let certain = targets.len() == 1;
            self.live(state, t, span, certain);
            self.bounds(state, t, offset, formation, span, certain);
            if !formation && effect.read {
                self.initialized(state, t, offset, span, certain);
            }
        }
    }

    pub fn release(
        &mut self,
        state: &State,
        targets: &Targets,
        offset: Num,
        span: Span,
        definite: bool,
    ) {
        if targets.is_empty() {
            self.emit(
                span,
                Predicate::ValidRelease {
                    object: Object::Unknown,
                    offset: Term::Unknown,
                },
                Unknown,
                "pointer provenance is unavailable",
            );
        }
        let range = state.facts.range(offset);
        for &target in targets {
            let result = match target {
                t if t.is_null() => (Proven, "null requires no release"),
                Target::Local(_) | Target::Expired(_) => {
                    (Violated, "automatic storage cannot be released")
                }
                Target::Retired => (Violated, "earlier allocation was released"),
                Target::Heap(_) | Target::Argument(_) => {
                    let r = &state.resources[&target];
                    if r.released && !r.live {
                        (Violated, "allocation has already been released")
                    } else if r.released || !r.live || matches!(target, Target::Argument(_)) {
                        (Unknown, "live heap provenance is not established")
                    } else if range.lo > 0 || range.hi < 0 {
                        (Violated, "pointer is not the allocation base")
                    } else if range.lo == 0 && range.hi == 0 {
                        (Proven, "live allocation at offset zero")
                    } else {
                        (Unknown, "base offset is not established")
                    }
                }
                _ => (Unknown, "pointer provenance is unavailable"),
            };
            self.candidate(
                span,
                Predicate::ValidRelease {
                    object: target.into(),
                    offset: state.facts.term(offset),
                },
                result,
                definite && targets.len() == 1,
            );
        }
    }

    pub fn returning(&mut self, state: &State, targets: &Targets, span: Span) {
        if targets.is_empty() {
            self.emit(
                span,
                Predicate::OutlivesReturn {
                    object: Object::Unknown,
                },
                Unknown,
                "return provenance is unavailable",
            );
        }
        for &t in targets {
            let result = match t {
                t if t.is_null() => (Proven, "null does not retain storage"),
                Target::Local(_) | Target::Expired(_) | Target::Retired => {
                    (Violated, "storage cannot outlive the function")
                }
                Target::Heap(_) | Target::Argument(_) => {
                    let r = &state.resources[&t];
                    if r.released && !r.live {
                        (Violated, "return points to released storage")
                    } else if r.released || !r.live || matches!(t, Target::Argument(_)) {
                        (Unknown, "lifetime beyond return is not established")
                    } else {
                        (Proven, "live heap storage survives return")
                    }
                }
                _ => (Unknown, "return provenance is unavailable"),
            };
            self.candidate(
                span,
                Predicate::OutlivesReturn { object: t.into() },
                result,
                targets.len() == 1,
            );
        }
    }

    pub fn discharge(&mut self, site: usize, r: &Resource, span: Span) {
        let (status, reason) = if !r.live {
            (Proven, "no live allocation remains with this function")
        } else if r.released {
            (Unknown, "release is conditional")
        } else {
            (Violated, "successful allocation remains owned at this exit")
        };
        self.emit(
            span,
            Predicate::ReleasedOrTransferred { site },
            status,
            reason,
        );
    }

    pub fn distance(
        &mut self,
        left: ValueId,
        right: ValueId,
        a: &Targets,
        b: &Targets,
        span: Span,
    ) {
        let (status, reason) = if a.is_empty() || b.is_empty() {
            (Unknown, "pointer provenance is unavailable")
        } else if a
            .iter()
            .chain(b)
            .any(|t| matches!(t, Target::Argument(_) | Target::NullArgument(_)))
        {
            (Unknown, "caller pointer identity is unknown")
        } else if a.is_disjoint(b) || a.iter().all(|t| t.is_null()) || b.iter().all(|t| t.is_null())
        {
            (Violated, "no common object")
        } else if a == b
            && a.len() == 1
            && matches!(a.first(), Some(Target::Local(_) | Target::Heap(_)))
        {
            (Proven, "same unique object")
        } else {
            (Unknown, "multiple possible objects")
        };
        self.emit(span, Predicate::SameObject { left, right }, status, reason);
    }

    pub fn borrow(&mut self, span: Span, goal: Predicate, compatible: bool, certain: bool) {
        let result = if compatible {
            (Proven, "access modes or offsets are compatible")
        } else {
            (Violated, "overlap conflicts with exclusive access")
        };
        self.candidate(span, goal, result, certain);
    }
}
