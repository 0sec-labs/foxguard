use super::*;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Resize {
    pub old: Target,
    was_released: bool,
    definite: bool,
}

impl State {
    pub(super) fn number(&self, block: &Block, value: ValueId, summaries: &[Summary]) -> Num {
        let num = |v| self.number(block, v, summaries);
        match *expr(block, value) {
            Expr::Int { value } => Num::Const(i64::from(value)),
            Expr::Address { .. } | Expr::Allocate { .. } | Expr::Reallocate { .. } | Expr::Null => {
                Num::ZERO
            }
            Expr::Read {
                place: Place::Local(p),
            } => self.numbers.get(&p.0).copied().unwrap_or_default(),
            Expr::Unary {
                op: Unary::Neg,
                operand,
            } => num(operand).scale(-1),
            Expr::Binary { op, left, right } => {
                let (a, b) = (num(left), num(right));
                let exact = a.binary(op, b);
                if exact == Num::Unknown
                    && matches!(op, Binary::Add | Binary::Sub | Binary::Mul | Binary::Div)
                {
                    self.facts
                        .range(a)
                        .arithmetic(op, self.facts.range(b))
                        .number()
                } else {
                    exact
                }
            }
            Expr::Distance { left, right } => {
                // Offsets of caller pointers are relative to their individual
                // argument, not the underlying allocation. Two arguments may
                // point to different elements of the very same object.
                let origin = |v| {
                    let targets = holder(block, v).and_then(|p| self.pointers.get(&p));
                    let mut base = None;
                    for &t in targets.into_iter().flatten().filter(|t| !t.is_null()) {
                        let arg = match t {
                            Target::Argument(i) => Some(i),
                            _ => None,
                        };
                        if base.is_some_and(|prev| prev != arg) {
                            return None;
                        }
                        base = Some(arg);
                    }
                    Some(base.flatten())
                };
                match (origin(left), origin(right)) {
                    (Some(a), Some(b)) if a == b => num(left).binary(Binary::Sub, num(right)),
                    _ => Num::Unknown,
                }
            }
            Expr::Offset {
                base,
                index,
                subtract,
            } => num(base).binary(if subtract { Binary::Sub } else { Binary::Add }, num(index)),
            Expr::Call { function, ref args } => {
                let summary = &summaries[function.0];
                let offset = summary
                    .result_offset
                    .unwrap_or_default()
                    .substitute(|i| num(args[i]));
                // Alternative returned aliases may have different caller
                // offsets. Never use a relative offset as an absolute one.
                let mut result = None;
                for &target in &summary.returned {
                    let value = match target {
                        Target::Argument(i) => num(args[i]).add(offset),
                        Target::Fresh => offset,
                        _ => continue,
                    };
                    merge_num(&mut result, value);
                }
                result.unwrap_or(offset)
            }
            _ => Num::Unknown,
        }
    }

    pub(super) fn resolve_resize(&mut self, local: usize, success: bool) {
        let mut sites = self.pointers[&local].iter().filter_map(|t| match *t {
            Target::Heap(id) | Target::Failed(id) => Some(id),
            _ => None,
        });
        let Some(site) = sites.next() else {
            return;
        };
        if sites.next().is_some() {
            return;
        }
        if let Some(resize) = self.resizes.remove(&site) {
            let old = self.resources.get_mut(&resize.old).unwrap();
            if success {
                old.released = true;
                if resize.definite {
                    old.live = false;
                }
            } else {
                old.released = resize.was_released;
            }
        }
    }
}

impl Pass<'_, '_> {
    pub(super) fn length(
        &mut self,
        state: &State,
        block: &Block,
        bytes: ValueId,
        span: Span,
    ) -> Num {
        let size = state.number(block, bytes, self.summaries);
        if let Some(proof) = &mut self.proof {
            proof.allocation(state, size, span);
        }
        let range = state.facts.range(size);
        if range.hi < 4 || range.lo > i64::from(u32::MAX) {
            self.report(InvalidSize, span, None, || {
                "allocation size is outside the modeled range of 4..=4294967295 bytes".into()
            });
        }
        size.binary(Binary::Div, Num::Const(4))
    }

    pub(super) fn check_element(
        &mut self,
        state: &State,
        target: Target,
        effect: Effect,
        span: Span,
    ) -> bool {
        let Some(at) = effect.offset else {
            return false;
        };
        let region = state.regions.get(&target);
        let (len, origin) = match target {
            Target::Local(id) if self.f.locals[id].ty != Type::IntPtr => (
                region.map_or(Num::Const(1), |r| r.len),
                self.f.locals[id].span,
            ),
            Target::Heap(_) => (state.regions[&target].len, state.resources[&target].origin),
            _ => return false,
        };
        let range = state.facts.range(at);
        let extent = state.facts.range(len);
        if range.hi < 0 || state.facts.difference(len, at) <= 0 {
            self.bounds_error(span, origin);
            return true;
        }
        // An unconstrained parameter isn't evidence of a bug. Report a
        // straddling, finite range separately from a proven invalid access.
        if self.diagnostics.is_some()
            && range.lo > Interval::TOP.lo
            && range.hi < Interval::TOP.hi
            && extent.lo == extent.hi
            && (range.lo < 0 || range.hi >= extent.hi)
            && self.bounds_sites.insert(span.start_byte)
        {
            self.report_possible_bounds(span, origin, range, extent.hi);
        }
        if effect.read
            && region.is_some_and(|r| {
                !r.initialized(at) && !r.initialized(range.number()) && !r.covers_prefix(extent.hi)
            })
        {
            self.heap_error(
                UninitializedRead,
                span,
                origin,
                "element may be read before initialization",
            );
        }
        false
    }

    fn report_possible_bounds(&mut self, span: Span, origin: Span, range: Interval, len: i64) {
        self.heap_error(
            PossibleOutOfBounds,
            span,
            origin,
            &format!(
                "index range {}..={} may exceed the valid range 0..{len}",
                range.lo, range.hi
            ),
        );
    }

    fn bounds_error(&mut self, span: Span, origin: Span) {
        if self.diagnostics.is_some() && self.bounds_sites.insert(span.start_byte) {
            self.heap_error(
                OutOfBounds,
                span,
                origin,
                "pointer offset is outside the object's permitted range",
            );
        }
    }

    pub(super) fn check_offset(&mut self, state: &State, block: &Block, value: ValueId) {
        let targets = state.pointer(block, value, self.summaries);
        if self.diagnostics.is_none() && self.proof.is_none() {
            // Pointer formation checks its base even if the resulting
            // pointer is only returned, never read or written through.
            for target in targets {
                if let Target::NullArgument(i) = target {
                    self.summary.params[i].requires_nonnull = true;
                }
            }
            return;
        }
        let at = state.number(block, value, self.summaries);
        if let Some(proof) = &mut self.proof {
            let Expr::Offset { base, .. } = *expr(block, value) else {
                unreachable!()
            };
            proof.indirect(
                state,
                base,
                &targets,
                Effect {
                    offset: Some(at),
                    ..Effect::READ
                },
                block.instructions[value.0].span,
                true,
            );
            return;
        }
        for target in targets {
            let (len, origin) = match target {
                Target::Local(id) => (
                    state.regions.get(&target).map_or(Num::Const(1), |r| r.len),
                    self.f.locals[id].span,
                ),
                Target::Heap(_) => (state.regions[&target].len, state.resources[&target].origin),
                _ => continue,
            };
            // Forming one-past is legal, dereferencing it isn't.
            if state.facts.range(at).hi < 0 || state.facts.difference(len, at) < 0 {
                self.bounds_error(block.instructions[value.0].span, origin);
            }
        }
    }

    pub(super) fn valid_base(&mut self, targets: &Targets, offset: Num, span: Span) -> bool {
        // Relative to a formal, a nonzero displacement can still resolve
        // to the allocation base. Record attempts, including faulting ones.
        let mut relative = false;
        for &target in targets {
            if let Target::Argument(i) = target {
                relative = true;
                let effect = &mut self.summary.params[i];
                effect.may_free = true;
                merge_num(&mut effect.release_offset, offset);
            }
        }
        if !relative && matches!(offset, Num::Const(n) if n != 0) {
            self.report(InvalidFree, span, None, || {
                "free and realloc require the base of an allocation".into()
            });
            return false;
        }
        true
    }

    pub(super) fn resize(
        &mut self,
        state: &mut State,
        block: &Block,
        pointer: ValueId,
        delta: Num,
        len: Num,
        span: Span,
    ) -> Result<(), Diagnostic> {
        let targets = state.pointer(block, pointer, self.summaries);
        let offset = state.number(block, pointer, self.summaries).add(delta);
        if let Some(proof) = &mut self.proof {
            proof.release(state, &targets, offset, span, true);
        }
        let base = self.valid_base(&targets, offset, span);
        let via = holder(block, pointer);
        let mut region = Region::new(len, false);
        let site = span.start_byte;
        if base {
            for &target in &targets {
                match target {
                    Target::Local(id) | Target::Expired(id) => {
                        self.report(InvalidFree, span, Some(id), || {
                            "cannot realloc automatic storage".into()
                        })
                    }
                    Target::Retired => self.report(UseAfterFree, span, via, || {
                        "cannot realloc released storage".into()
                    }),
                    Target::Argument(_) | Target::Heap(_) => {
                        let r = state.resources.get_mut(&target).unwrap();
                        if r.released {
                            self.heap_error(
                                UseAfterFree,
                                span,
                                r.origin,
                                "cannot realloc released storage",
                            );
                        }
                        if unique_owner(&targets) == Some(target) && target != Target::Heap(site) {
                            // Success consumes the old allocation; failure preserves
                            // it. Until a guard distinguishes them, both are possible.
                            state.resizes.insert(
                                site,
                                Resize {
                                    old: target,
                                    was_released: r.released,
                                    definite: via.is_some_and(|p| r.holders.contains(&p)),
                                },
                            );
                            if let Some(old) = state.regions.get(&target) {
                                region = old.clone();
                                region.resize(len);
                            }
                        }
                        r.released = true;
                    }
                    _ => {}
                }
            }
        }
        self.allocate(state, span, region)
    }
}
