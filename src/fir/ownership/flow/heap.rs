//! Allocation-site abstraction. A resource is independent of the local
//! containing its address: losing a pointer does not discharge the debt.
use super::*;

#[derive(Clone)]
pub(super) struct Resource {
    pub(super) origin: Span,
    pub live: bool,
    pub(super) released: bool,
    // Must aliases conditional on the resource being live. A may-points-to
    // set alone cannot distinguish `if (c) p = NULL; free(p);` from a release
    // on every path. The latter must also work for branch-local allocations.
    pub(super) holders: BTreeSet<usize>,
}

impl Resource {
    pub fn argument(span: Span, p: usize) -> Self {
        Self {
            origin: span,
            live: true,
            released: false,
            holders: BTreeSet::from([p]),
        }
    }

    pub fn cost(&self) -> usize {
        1 + self.holders.len()
    }

    pub fn join(&mut self, other: &Self) -> bool {
        let before = (self.live, self.released, self.holders.len());
        if other.live {
            if self.live {
                self.holders.retain(|p| other.holders.contains(p));
            } else {
                self.holders.clone_from(&other.holders);
            }
        }
        self.live |= other.live;
        self.released |= other.released;
        before != (self.live, self.released, self.holders.len())
    }
}

impl State {
    pub(super) fn forget_pointer(&mut self, p: usize) {
        if let Some(old) = self.pointers.remove(&p) {
            for t in old {
                if let Some(r) = self.resources.get_mut(&t) {
                    r.holders.remove(&p);
                }
            }
        }
    }

    pub(super) fn store_pointer(
        &mut self,
        p: usize,
        targets: Targets,
        block: &Block,
        value: ValueId,
        summaries: &[Summary],
    ) {
        if holder(block, value) == Some(p) {
            return;
        }
        let guaranteed: Vec<_> = targets
            .iter()
            .copied()
            .filter(|&t| self.carries(t, block, value, summaries))
            .collect();
        self.forget_pointer(p);
        for t in guaranteed {
            self.resources.get_mut(&t).unwrap().holders.insert(p);
        }
        self.pointers.insert(p, targets);
    }

    fn carries(
        &self,
        target: Target,
        block: &Block,
        value: ValueId,
        summaries: &[Summary],
    ) -> bool {
        let Some(r) = self.resources.get(&target) else {
            return false;
        };
        if target == Target::Heap(block.instructions[value.0].span.start_byte) {
            return true;
        }
        let carries_arg = |v| holder(block, v).is_some_and(|p| r.holders.contains(&p));
        if let Expr::Call { function, args } = expr(block, value) {
            return summaries[function.0].returned.iter().all(|t| match *t {
                Target::Argument(i) | Target::NullArgument(i) => carries_arg(args[i]),
                _ => false,
            });
        }
        carries_arg(value)
    }

    pub(super) fn narrow_heap(&mut self, p: usize, nonnull: bool) {
        self.resolve_resize(p, nonnull);
        let targets = &self.pointers[&p];
        if !nonnull {
            // On the failed-allocation branch there is no object to free.
            for r in self.resources.values_mut() {
                if r.holders.contains(&p) {
                    r.live = false;
                }
            }
        } else if let Some(Target::Heap(site)) = unique_owner(targets) {
            for other in self.pointers.values_mut() {
                other.remove(&Target::Failed(site));
            }
        }
    }
}

impl Pass<'_, '_> {
    pub(super) fn heap_error(
        &mut self,
        code: OwnershipCode,
        span: Span,
        origin: Span,
        message: &str,
    ) {
        if let Some(out) = &mut self.diagnostics {
            out.push(OwnershipDiagnostic {
                function: self.f.name,
                code,
                message: message.into(),
                span,
                related: Some(origin),
            });
        }
    }

    fn leak(&mut self, site: Span, exit: Span) {
        if self.diagnostics.is_some() && self.leaks.insert(site.start_byte) {
            self.heap_error(
                HeapLeak,
                site,
                exit,
                "allocation may be lost without being freed or returned",
            );
        }
    }

    pub(super) fn allocate(
        &mut self,
        state: &mut State,
        span: Span,
        region: Region,
    ) -> Result<(), Diagnostic> {
        let target = Target::Heap(span.start_byte);
        state.kill_region(target);
        state.regions.insert(target, region);
        let fresh = Resource {
            origin: span,
            live: true,
            released: false,
            holders: BTreeSet::new(),
        };
        if let Some(old) = state.resources.insert(target, fresh) {
            // Re-entering a site starts a new generation. Never let a stale
            // alias refer to the next successful allocation in a loop.
            if let Some(proof) = &mut self.proof {
                proof.discharge(span.start_byte, &old, span);
            }
            if old.live {
                self.leak(old.origin, span);
            }
            self.budget.charge(span, state.pointers.len())?;
            for set in state.pointers.values_mut() {
                if set.remove(&target) && old.released {
                    set.insert(Target::Retired);
                }
                if set.remove(&Target::Failed(span.start_byte)) {
                    set.insert(Target::Null);
                }
            }
        }
        Ok(())
    }

    pub(super) fn release(
        &mut self,
        state: &mut State,
        targets: &Targets,
        via: Option<usize>,
        span: Span,
        definite: bool,
        offset: Num,
    ) {
        if let Some(proof) = &mut self.proof {
            proof.release(state, targets, offset, span, definite);
        }
        if !self.valid_base(offset, span) {
            return;
        }
        for &t in targets {
            match t {
                Target::Local(id) | Target::Expired(id) => {
                    self.report(InvalidFree, span, Some(id), || {
                        "cannot free automatic storage".into()
                    })
                }
                Target::Retired => self.report(DoubleFree, span, via, || {
                    "allocation from an earlier iteration may already be freed".into()
                }),
                Target::Argument(_) | Target::Heap(_) => {
                    if let Target::Argument(i) = t {
                        self.summary.params[i].may_free = true;
                        merge_num(&mut self.summary.params[i].release_offset, offset);
                    }
                    let r = state.resources.get_mut(&t).unwrap();
                    if r.released {
                        self.heap_error(
                            DoubleFree,
                            span,
                            r.origin,
                            "allocation may already be freed",
                        );
                    }
                    r.released = true;
                    if definite && via.is_some_and(|p| r.holders.contains(&p)) {
                        r.live = false;
                    }
                }
                _ => {} // free(NULL) is defined and has no effect.
            }
        }
    }

    pub(super) fn check_heap_access(
        &mut self,
        state: &State,
        t: Target,
        effect: Effect,
        span: Span,
    ) -> bool {
        if effect.mode().is_none() {
            return false;
        }
        if t == Target::Retired {
            self.report(UseAfterFree, span, None, || {
                "access through an alias freed in a previous iteration".into()
            });
            return true;
        }
        if let Some(r) = state.resources.get(&t) {
            if r.released {
                self.heap_error(
                    UseAfterFree,
                    span,
                    r.origin,
                    "access may use a freed allocation",
                );
            }
            if !r.live {
                return true;
            }
        }
        false
    }

    pub(super) fn transfer(
        &mut self,
        state: &mut State,
        t: Target,
        block: &Block,
        value: ValueId,
    ) -> Target {
        let carried = state.carries(t, block, value, self.summaries);
        let span = block.instructions[value.0].span;
        if let Some(r) = state.resources.get_mut(&t) {
            if r.released {
                self.heap_error(
                    UseAfterFree,
                    span,
                    r.origin,
                    "returning a pointer to freed storage",
                );
                if !r.live {
                    return Target::InvalidReturn;
                }
            }
            if matches!(t, Target::Heap(_)) {
                if carried {
                    r.live = false;
                }
                if let Target::Heap(site) = t {
                    if let Some(bounds::Resize {
                        old: Target::Argument(p),
                        ..
                    }) = state.resizes.get(&site)
                    {
                        self.summary.resize_from = Some(*p);
                    }
                }
                let region = &state.regions[&t];
                self.summary
                    .region
                    .get_or_insert_with(|| region.clone())
                    .join(region);
                return Target::Fresh;
            }
        }
        match t {
            Target::Failed(_) => Target::Null,
            Target::Retired => {
                self.report(UseAfterFree, span, None, || {
                    "returning an alias freed in a previous iteration".into()
                });
                Target::InvalidReturn
            }
            _ => t,
        }
    }

    pub(super) fn exit(&mut self, state: &State, span: Span) {
        for (&t, r) in &state.resources {
            if let (Some(proof), Target::Heap(site)) = (&mut self.proof, t) {
                proof.discharge(site, r, span);
            }
            if r.live {
                match t {
                    Target::Argument(p) => {
                        self.remaining_args.insert(p);
                    }
                    Target::Heap(_) => self.leak(r.origin, span),
                    _ => unreachable!(),
                }
            }
        }
    }
}
