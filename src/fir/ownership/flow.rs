mod bounds;
mod heap;
mod obligations;
mod reason;
use super::*;
use heap::Resource;
use loans::{Cursor, Loans, Mode};
use OwnershipCode::*;

#[derive(Clone, Default)]
pub(super) struct State {
    uninitialized: BTreeSet<usize>,
    // A missing must-initialized fact is not proof of an invalid read.
    // In proof mode, intersect must-never-written facts at joins too.
    untouched: BTreeSet<Target>,
    pointers: BTreeMap<usize, Targets>,
    /// Original caller cells initialized on every path here. A write at
    /// p[0] cannot discharge a later read of the original contents of p[1].
    written: BTreeSet<(usize, Num)>,
    resources: BTreeMap<Target, Resource>,
    numbers: BTreeMap<usize, Num>,
    facts: Facts,
    // (region, counter) => [0, counter) is initialized. The bit says
    // whether the element at counter itself was also written.
    prefixes: BTreeMap<(Target, usize), bool>,
    regions: BTreeMap<Target, Region>,
    resizes: BTreeMap<usize, bounds::Resize>,
}

impl State {
    fn entry(f: &Function<'_>) -> Self {
        let mut state = Self::default();
        for (i, param) in f.locals[..f.parameter_count].iter().enumerate() {
            state.numbers.insert(
                i,
                if param.ty == Type::IntPtr {
                    Num::ZERO
                } else {
                    Num::Param(i, 1, 0)
                },
            );
            if param.ty == Type::IntPtr {
                state
                    .resources
                    .insert(Target::Argument(i), Resource::argument(param.span, i));
                state.pointers.insert(
                    i,
                    Targets::from([Target::Argument(i), Target::NullArgument(i)]),
                );
            }
        }
        state
    }

    fn snapshot(&self, f: &Function<'_>) -> proof::EntryFacts {
        let mut out = self.facts.snapshot();
        for (&id, &n) in &self.numbers {
            if f.locals[id].ty == Type::Int && n != Num::Unknown {
                out.scalars.push((id, self.facts.term(n)));
            }
        }
        for (&id, targets) in &self.pointers {
            let mut live = targets.iter().copied().filter(|t| !t.is_null());
            let owner = live.next();
            if live.next().is_some() || targets.is_empty() {
                continue; // no single origin to propose
            }
            let target = owner.unwrap_or(Target::Null);
            let length = match target {
                Target::Local(_) => self.regions.get(&target).map_or(Num::Const(1), |r| r.len),
                Target::Heap(_) => self.regions[&target].len,
                Target::Argument(_) | Target::Null => Num::Unknown,
                _ => continue,
            };
            let offset = self.numbers.get(&id).copied().unwrap_or_default();
            out.pointers.push((
                id,
                target.into(),
                self.facts.term(offset),
                self.facts.term(length),
                targets.iter().any(|t| t.is_null()),
            ));
        }
        out
    }

    fn cost(&self) -> usize {
        1 + self.uninitialized.len()
            + self.untouched.len()
            + self.written.len()
            + self.resources.values().map(Resource::cost).sum::<usize>()
            + self.numbers.len()
            + self.facts.cost()
            + self.prefixes.len()
            + self.resizes.len()
            + self.regions.values().map(Region::cost).sum::<usize>()
            + self.pointers.len()
            + self.pointers.values().map(Targets::len).sum::<usize>()
    }

    fn join(&mut self, other: &Self, header: Option<&Block>) -> bool {
        let before = self.uninitialized.len();
        self.uninitialized.extend(&other.uninitialized);
        let mut changed = before != self.uninitialized.len();
        let before = self.untouched.len();
        self.untouched.retain(|t| other.untouched.contains(t));
        changed |= before != self.untouched.len();
        let before = self.written.len();
        self.written.retain(|p| other.written.contains(p));
        changed |= before != self.written.len();
        changed |= self.join_symbols(other, header);
        let before = self.resizes.len();
        self.resizes.retain(|k, v| other.resizes.get(k) == Some(v));
        changed |= before != self.resizes.len();
        for (&target, incoming) in &other.regions {
            if let Some(region) = self.regions.get_mut(&target) {
                changed |= region.join(incoming);
            } else {
                self.regions.insert(target, incoming.clone());
                changed = true;
            }
        }
        for (&target, incoming) in &other.resources {
            if let Some(resource) = self.resources.get_mut(&target) {
                changed |= resource.join(incoming);
            } else {
                self.resources.insert(target, incoming.clone());
                changed = true;
            }
        }
        for (&p, targets) in &other.pointers {
            let set = self.pointers.entry(p).or_default();
            let before = set.len();
            set.extend(targets);
            changed |= before != set.len();
        }
        changed
    }

    fn end(&mut self, id: usize, ty: Type) {
        self.untouched.remove(&Target::Local(id));
        self.forget_scalar(id, false);
        if self.regions.remove(&Target::Local(id)).is_some() {
            self.kill_region(Target::Local(id));
        }
        self.uninitialized.remove(&id);
        if ty == Type::IntPtr {
            self.forget_pointer(id);
        } else {
            // A later iteration may make the same LocalId live again. It
            // must not bring back pointers to the preceding incarnation.
            for targets in self.pointers.values_mut() {
                if targets.remove(&Target::Local(id)) {
                    targets.insert(Target::Expired(id));
                }
            }
        }
    }

    // Pointer provenance stays with the base, independent of its offset.
    // Calls can appear only as complete right-hand sides or return values.
    fn pointer(&self, block: &Block, v: ValueId, summaries: &[Summary]) -> Targets {
        match expr(block, v) {
            Expr::Offset { base, .. } => self.pointer(block, *base, summaries),
            Expr::Allocate { .. } | Expr::Reallocate { .. } => {
                let site = block.instructions[v.0].span.start_byte;
                Targets::from([Target::Heap(site), Target::Failed(site)])
            }
            Expr::Address { local } => Targets::from([Target::Local(local.0)]),
            Expr::Null => Targets::from([Target::Null]),
            Expr::Read {
                place: Place::Local(p),
            } => self.pointers.get(&p.0).cloned().unwrap_or_default(),
            Expr::Call { function, args } => {
                let mut result = Targets::new();
                let returned = &summaries[function.0].returned;
                for &t in returned {
                    match t {
                        Target::Null if returned.contains(&Target::Fresh) => {
                            result.insert(Target::Failed(block.instructions[v.0].span.start_byte));
                        }
                        Target::Fresh => {
                            result.insert(Target::Heap(block.instructions[v.0].span.start_byte));
                        }
                        Target::Argument(i) | Target::NullArgument(i) => {
                            result.extend(
                                self.pointer(block, args[i], summaries)
                                    .into_iter()
                                    .filter(|arg| arg.is_null() == t.is_null()),
                            );
                        }
                        _ => {
                            result.insert(t);
                        }
                    }
                }
                result
            }
            _ => unreachable!("non-pointer FIR value"),
        }
    }

    fn initialize(&mut self, target: Target, offset: Num) {
        if let Some(region) = self.regions.get_mut(&target) {
            region.write(offset);
            return;
        }
        match target {
            Target::Local(id) if offset == Num::ZERO => {
                self.forget_scalar(id, false);
                self.uninitialized.remove(&id);
            }
            Target::Argument(p) if matches!(offset, Num::Const(_) | Num::Param(..)) => {
                self.written.insert((p, offset));
            }
            _ => {}
        }
    }

    /// Narrow only facts represented by FIR, never a guess from source text.
    fn refine(
        &mut self,
        block: &Block,
        condition: ValueId,
        truth: bool,
        summaries: &[Summary],
    ) -> bool {
        if let Some(feasible) = self.assume_integer(block, condition, truth, summaries) {
            return feasible;
        }
        let (value, nonnull) = match *expr(block, condition) {
            Expr::Binary {
                op: op @ (Binary::Eq | Binary::Ne),
                left,
                right,
            } => {
                let ptr = if matches!(expr(block, left), Expr::Null) {
                    right
                } else if matches!(expr(block, right), Expr::Null) {
                    left
                } else {
                    return true;
                };
                (ptr, truth == (op == Binary::Ne))
            }
            _ => (condition, truth),
        };
        match expr(block, value) {
            Expr::Address { .. } => nonnull,
            Expr::Null => !nonnull,
            Expr::Read {
                place: Place::Local(p),
            } => {
                let Some(targets) = self.pointers.get_mut(&p.0) else {
                    return true;
                };
                if targets.is_empty() {
                    return true;
                }
                targets.retain(|t| t.is_null() != nonnull);
                if targets.is_empty() {
                    return false;
                }
                self.narrow_heap(p.0, nonnull);
                true
            }
            _ => true,
        }
    }
}

#[derive(Default)]
pub(super) struct Entry {
    pub state: Option<State>,
    pub successors: Vec<usize>,
}

pub(super) fn solve(
    f: &Function<'_>,
    summaries: &[Summary],
    budget: &mut Budget,
    track_writes: bool,
) -> Result<(Vec<Entry>, Summary), Diagnostic> {
    let mut graph: Vec<_> = (0..f.blocks.len()).map(|_| Entry::default()).collect();
    let back_edges = reason::back_edges(f);
    graph[0].state = Some(State::entry(f));
    let mut pass = Pass::new(f, summaries, budget);
    pass.track_writes = track_writes;
    let mut work = VecDeque::from([0]);
    let mut queued = vec![false; graph.len()];
    while let Some(i) = work.pop_front() {
        queued[i] = false;
        let block = &f.blocks[i];
        let input = graph[i].state.as_ref().unwrap();
        pass.budget.charge(
            block.terminator.span,
            input.cost() + block.instructions.len(),
        )?;
        let mut state = input.clone();
        pass.run(block, &mut state)?;
        if matches!(block.terminator.edge, Edge::Branch { .. }) {
            // Edge refinement may visit the alias sets and prefix invariants.
            pass.budget.charge(block.terminator.span, state.cost())?;
        }
        let mut propagate = |next: BlockId, state: State| -> Result<(), Diagnostic> {
            pass.budget.charge(block.terminator.span, state.cost())?;
            if !graph[i].successors.contains(&next.0) {
                graph[i].successors.push(next.0);
            }
            let entry = &mut graph[next.0].state;
            let changed = if let Some(old) = entry {
                let header = back_edges
                    .contains(&(i, next.0))
                    .then_some(&f.blocks[next.0]);
                old.join(&state, header)
            } else {
                *entry = Some(state);
                true
            };
            if changed && !queued[next.0] {
                queued[next.0] = true;
                work.push_back(next.0);
            }
            Ok(())
        };
        match block.terminator.edge {
            Edge::Jump { target } => propagate(target, state)?,
            Edge::Branch { condition, yes, no } => {
                let mut positive = state.clone();
                if positive.refine(block, condition, true, summaries) {
                    propagate(yes, positive)?;
                }
                if state.refine(block, condition, false, summaries) {
                    propagate(no, state)?;
                }
            }
            Edge::Return { .. } => {
                if let Some(writes) = &mut pass.return_writes {
                    writes.retain(|i| state.written.contains(i));
                } else {
                    pass.return_writes = Some(state.written);
                }
            }
        }
    }
    if let Some(writes) = pass.return_writes {
        for (i, offset) in writes {
            let param = &mut pass.summary.params[i];
            if param.offset == Some(offset) {
                param.initializes = true;
            }
        }
    }
    for (i, param) in pass.summary.params.iter_mut().enumerate() {
        param.consumes = param.may_free && !pass.remaining_args.contains(&i);
    }
    Ok((graph, pass.summary))
}

pub(super) fn diagnose<'s>(
    f: &Function<'s>,
    graph: &[Entry],
    exits: &[Loans],
    summaries: &[Summary],
    output: &mut Output<'_, 's>,
    budget: &mut Budget,
) -> Result<(), Diagnostic> {
    let mut pass = Pass::new(f, summaries, budget);
    match output {
        Output::Diagnostics(out) => pass.diagnostics = Some(out),
        Output::Proof(out, entries) => {
            if let Some(entries) = entries {
                let mut blocks = Vec::with_capacity(graph.len());
                for (block, entry) in f.blocks.iter().zip(graph) {
                    if let Some(s) = &entry.state {
                        pass.budget.charge(block.terminator.span, s.cost())?;
                    }
                    blocks.push(entry.state.as_ref().map(|s| s.snapshot(f)));
                }
                entries.push(blocks);
            }
            pass.track_writes = true;
            pass.proof = Some(obligations::Emitter::new(f, out));
        }
    }
    for (i, entry) in graph.iter().enumerate() {
        if let Some(input) = &entry.state {
            let block = &f.blocks[i];
            pass.cursor = Some(Cursor::backward(block, &exits[i], summaries, true));
            if let Some(proof) = &mut pass.proof {
                proof.block = BlockId(i);
            }
            pass.run(block, &mut input.clone())?;
            if let Some(proof) = &pass.proof {
                proof.finish_block()?;
            }
        }
    }
    Ok(())
}

struct Pass<'a, 's> {
    f: &'a Function<'s>,
    summaries: &'a [Summary],
    summary: Summary,
    return_writes: Option<BTreeSet<(usize, Num)>>,
    remaining_args: BTreeSet<usize>,
    leaks: BTreeSet<usize>,
    bounds_sites: BTreeSet<usize>,
    budget: &'a mut Budget,
    diagnostics: Option<&'a mut Vec<OwnershipDiagnostic<'s>>>,
    track_writes: bool,
    proof: Option<obligations::Emitter<'a, 's>>,
    cursor: Option<Cursor>,
}

impl<'a, 's> Pass<'a, 's> {
    fn new(f: &'a Function<'s>, summaries: &'a [Summary], budget: &'a mut Budget) -> Self {
        Self {
            f,
            summaries,
            summary: Summary::new(f),
            return_writes: None,
            remaining_args: BTreeSet::new(),
            leaks: BTreeSet::new(),
            bounds_sites: BTreeSet::new(),
            budget,
            diagnostics: None,
            track_writes: false,
            proof: None,
            cursor: None,
        }
    }

    fn report(
        &mut self,
        code: OwnershipCode,
        span: Span,
        related: Option<usize>,
        message: impl FnOnce() -> String,
    ) {
        if let Some(out) = &mut self.diagnostics {
            out.push(OwnershipDiagnostic {
                function: self.f.name,
                code,
                span,
                message: message(),
                related: related.map(|id| self.f.locals[id].span),
            });
        }
    }

    fn run(&mut self, block: &Block, state: &mut State) -> Result<(), Diagnostic> {
        let f = self.f;
        for (index, i) in block.instructions.iter().enumerate() {
            if let Some(proof) = &mut self.proof {
                proof.instruction = Some(index);
            }
            if self.track_writes {
                match i.action {
                    Action::Live { local } => {
                        state.untouched.insert(Target::Local(local.0));
                    }
                    Action::InitArray { local, .. }
                    | Action::Store {
                        place: Place::Local(local),
                        ..
                    } => {
                        state.untouched.remove(&Target::Local(local.0));
                    }
                    Action::Eval {
                        expr: Expr::Allocate { zeroed: false, .. },
                        ..
                    } => {
                        state.untouched.insert(Target::Heap(i.span.start_byte));
                    }
                    _ => {}
                }
            }
            if let Some(cursor) = &mut self.cursor {
                cursor.advance(index);
            }
            match &i.action {
                Action::Live { local } => {
                    if let Type::IntArray { length } = f.locals[local.0].ty {
                        state.regions.insert(
                            Target::Local(local.0),
                            Region::new(Num::Const(i64::from(length)), false),
                        );
                    } else {
                        state.uninitialized.insert(local.0);
                    }
                }
                Action::InitArray { local, .. } => {
                    let region = state.regions.get_mut(&Target::Local(local.0)).unwrap();
                    *region = Region::new(region.len, true);
                }
                Action::Dead { local } => {
                    self.budget.charge(i.span, state.pointers.len())?;
                    state.end(local.0, f.locals[local.0].ty);
                }
                Action::Store {
                    place: Place::Local(p),
                    value,
                } if f.locals[p.0].ty == Type::IntPtr => {
                    let targets = state.pointer(block, *value, self.summaries);
                    self.budget.charge(i.span, targets.len())?;
                    let offset = state.number(block, *value, self.summaries);
                    state.numbers.insert(p.0, offset);
                    state.store_pointer(p.0, targets, block, *value, self.summaries);
                    state.uninitialized.remove(&p.0);
                }
                Action::Store { place, value } => {
                    let number = state.number(block, *value, self.summaries);
                    self.access_place(block, state, *place, Effect::WRITE, i.span)?;
                    if let Place::Local(id) = place {
                        state.store_integer(id.0, block, *value, number);
                    }
                }
                Action::Eval {
                    expr: Expr::Offset { .. },
                    ..
                } => self.check_offset(state, block, ValueId(index)),
                Action::Eval {
                    expr: Expr::Distance { left, right },
                    ..
                } => {
                    let a = state.pointer(block, *left, self.summaries);
                    let b = state.pointer(block, *right, self.summaries);
                    if let Some(proof) = &mut self.proof {
                        proof.distance(*left, *right, &a, &b, i.span);
                    }
                    if a.is_disjoint(&b) && !a.is_empty() && !b.is_empty() {
                        self.report(InvalidPointerDifference, i.span, None, || {
                            "pointer subtraction requires the same object".into()
                        });
                    }
                }
                Action::Eval {
                    expr: Expr::Read { place },
                    ..
                } => {
                    self.access_place(block, state, *place, Effect::READ, i.span)?;
                }
                Action::Eval {
                    expr: Expr::Allocate { bytes, zeroed },
                    ..
                } => {
                    let len = self.length(state, block, *bytes, i.span);
                    self.allocate(state, i.span, Region::new(len, *zeroed))?;
                }
                Action::Eval {
                    expr: Expr::Reallocate { pointer, bytes },
                    ..
                } => {
                    let len = self.length(state, block, *bytes, i.span);
                    self.resize(state, block, *pointer, Num::ZERO, len, i.span)?;
                }
                Action::Eval {
                    expr: Expr::Free { pointer },
                    ..
                } => {
                    let targets = state.pointer(block, *pointer, self.summaries);
                    let offset = state.number(block, *pointer, self.summaries);
                    self.release(
                        state,
                        &targets,
                        holder(block, *pointer),
                        i.span,
                        true,
                        offset,
                    );
                }
                Action::Eval {
                    expr: Expr::Call { function, args },
                    ..
                } => {
                    self.call(block, state, *function, args, i.span)?;
                    if let Some(region) = &self.summaries[function.0].region {
                        let region =
                            region.substitute(|p| state.number(block, args[p], self.summaries));
                        if let Some(p) = self.summaries[function.0].resize_from {
                            let delta = self.summaries[function.0].params[p]
                                .release_offset
                                .unwrap_or(Num::ZERO)
                                .substitute(|i| state.number(block, args[i], self.summaries));
                            self.resize(state, block, args[p], delta, region.len, i.span)?;
                        } else {
                            self.allocate(state, i.span, region)?;
                        }
                    }
                }
                _ => {}
            }
            // The frontend emits lifetime ends *after* evaluating a return
            // operand. Capture provenance now, before the locals disappear.
            if f.return_type == Type::IntPtr
                && matches!(block.terminator.edge,
                Edge::Return { value: Some(ValueId(v)) } if v == index)
            {
                let targets = state.pointer(block, ValueId(index), self.summaries);
                if let Some(proof) = &mut self.proof {
                    proof.returning(state, &targets, i.span);
                }
                for t in targets {
                    if !t.is_null() {
                        merge_num(
                            &mut self.summary.result_offset,
                            state.number(block, ValueId(index), self.summaries),
                        );
                    }
                    let result = match t {
                        Target::Local(id) => {
                            self.report(EscapingBorrow, i.span, Some(id), || {
                                format!(
                                    "returning a pointer to local `{}` outlives its storage",
                                    f.locals[id].name
                                )
                            });
                            Target::InvalidReturn
                        }
                        Target::Expired(_) => Target::InvalidReturn,
                        other => self.transfer(state, other, block, ValueId(index)),
                    };
                    self.summary.returned.insert(result);
                }
            }
        }
        if matches!(block.terminator.edge, Edge::Return { .. }) {
            if let Some(proof) = &mut self.proof {
                proof.instruction = None;
            }
            self.exit(state, block.terminator.span);
        }
        Ok(())
    }

    fn access_place(
        &mut self,
        block: &Block,
        state: &mut State,
        place: Place,
        effect: Effect,
        span: Span,
    ) -> Result<(), Diagnostic> {
        let f = self.f;
        match place {
            Place::Local(id) => {
                let target = Target::Local(id.0);
                if effect.read {
                    if let Some(proof) = &mut self.proof {
                        proof.initialized(state, target, Num::ZERO, span, true);
                        if let Some(targets) = state.pointers.get(&id.0) {
                            for &t in targets {
                                if matches!(
                                    t,
                                    Target::Expired(_) | Target::Retired | Target::InvalidReturn
                                ) || state.resources.get(&t).is_some_and(|r| r.released)
                                {
                                    proof.live(state, t, span, targets.len() == 1);
                                }
                            }
                        }
                    }
                }
                self.access(state, target, None, effect, span)?;
                if effect.read && f.locals[id.0].ty == Type::IntPtr {
                    if let Some(expired) = state.pointers.get(&id.0).and_then(|ts| {
                        ts.iter()
                            .find(|t| matches!(t, Target::Expired(_) | Target::InvalidReturn))
                    }) {
                        let owner = if let Target::Expired(x) = *expired {
                            Some(x)
                        } else {
                            None
                        };
                        self.report(ExpiredBorrow, span, owner, || {
                            format!(
                                "`{}` may point to storage whose lifetime has ended",
                                f.locals[id.0].name
                            )
                        });
                    }
                }
            }
            Place::Indirect(v) => {
                let targets = state.pointer(block, v, self.summaries);
                let offset = state.number(block, v, self.summaries);
                let effect = Effect {
                    offset: Some(offset),
                    ..effect
                };
                if let Some(proof) = &mut self.proof {
                    proof.indirect(state, v, &targets, effect, span, false);
                }
                self.indirect(state, &targets, holder(block, v), effect, span)?;
                if effect.write {
                    if let Some(t) = unique_owner(&targets) {
                        state.initialize(t, offset);
                        state.record_write(block, v, t, self.summaries);
                    }
                }
            }
        }
        Ok(())
    }

    fn indirect(
        &mut self,
        state: &mut State,
        targets: &Targets,
        via: Option<usize>,
        effect: Effect,
        span: Span,
    ) -> Result<(), Diagnostic> {
        if effect.requires_nonnull
            && (targets
                .iter()
                .any(|t| matches!(t, Target::Null | Target::Failed(_)))
                || (!targets.is_empty() && targets.iter().all(|t| t.is_null())))
        {
            self.report(NullDereference, span, via, || {
                "a null pointer may be dereferenced here".into()
            });
        }
        for &target in targets {
            self.access(state, target, via, effect, span)?;
            // A may-write kills the previous scalar value even when it
            // cannot establish definite initialization.
            if effect.write {
                state.untouched.remove(&target);
                if let Target::Local(id) = target {
                    state.forget_scalar(id, false);
                }
            }
        }
        Ok(())
    }

    fn access(
        &mut self,
        state: &State,
        target: Target,
        via: Option<usize>,
        effect: Effect,
        span: Span,
    ) -> Result<(), Diagnostic> {
        let f = self.f;
        if self.check_heap_access(state, target, effect, span) {
            return Ok(());
        }
        if self.check_element(state, target, effect, span) {
            return Ok(());
        }
        let owner = match target {
            Target::Heap(_) => "the heap allocation",
            Target::Argument(p) => {
                let param = &mut self.summary.params[p];
                param.read |= effect.read
                    && !effect
                        .offset
                        .is_some_and(|at| state.written.contains(&(p, at)));
                param.write |= effect.write;
                if let Some(offset) = effect.offset {
                    merge_num(&mut param.offset, offset);
                }
                f.locals[p].name
            }
            Target::NullArgument(p) => {
                self.summary.params[p].requires_nonnull |= effect.requires_nonnull;
                return Ok(());
            }
            Target::Local(id) => {
                if effect.read && state.uninitialized.contains(&id) {
                    self.report(UninitializedRead, span, Some(id), || {
                        format!("`{}` may be read before initialization", f.locals[id].name)
                    });
                }
                // Pointers to pointer slots are not part of the FIR subset.
                if f.locals[id].ty == Type::IntPtr {
                    return Ok(());
                }
                f.locals[id].name
            }
            _ => return Ok(()),
        };
        if let (Some(cursor), Some(mode)) = (&self.cursor, effect.mode()) {
            self.budget.charge(span, cursor.active.len())?;
            for (&other, &loan) in &cursor.active {
                let distinct = matches!((effect.offset, state.numbers.get(&other)), (Some(Num::Const(a)),Some(Num::Const(b))) if a != *b);
                if via == Some(other) {
                    continue;
                }
                let compatible = distinct || (mode == Mode::Shared && loan == Mode::Shared);
                if compatible && self.proof.is_none() {
                    continue;
                }
                if let Some(set) = state
                    .pointers
                    .get(&other)
                    .filter(|set| set.contains(&target))
                {
                    if let Some(proof) = &mut self.proof {
                        let same = matches!((effect.offset, state.numbers.get(&other)), (Some(Num::Const(a)),Some(Num::Const(b))) if a == *b);
                        let certain = same
                            && set.len() == 1
                            && via.is_none_or(|p| {
                                state.pointers.get(&p).is_some_and(|s| s.len() == 1)
                            });
                        proof.borrow(
                            span,
                            proof::Predicate::CompatibleBorrow {
                                object: target.into(),
                                via: via.map(LocalId),
                                competing: LocalId(other),
                                write: effect.write,
                                exclusive: loan == Mode::Exclusive,
                            },
                            compatible,
                            certain,
                        );
                        continue;
                    }
                    let action = if effect.write { "write" } else { "read" };
                    let kind = if loan == Mode::Shared {
                        "shared"
                    } else {
                        "exclusive"
                    };
                    self.report(BorrowConflict, span, Some(other), || format!("{action} of `{owner}` conflicts with the live {kind} borrow through `{}`", f.locals[other].name));
                    break;
                }
            }
        }
        Ok(())
    }

    fn call(
        &mut self,
        block: &Block,
        state: &mut State,
        function: FunctionId,
        args: &[ValueId],
        span: Span,
    ) -> Result<(), Diagnostic> {
        let mut peers = BTreeMap::new();
        let mut initialized = Vec::new();
        let mut releases = Vec::new();
        let summaries = self.summaries;
        let summary = &summaries[function.0];
        for (param, (&arg, &effect)) in args.iter().zip(&summary.params).enumerate() {
            if effect == Effect::default() {
                continue;
            }
            let targets = state.pointer(block, arg, self.summaries);
            let via = holder(block, arg);
            let arg_span = block.instructions[arg.0].span;
            let number = |i: usize| state.number(block, args[i], summaries);
            let base = state.number(block, arg, self.summaries);
            let offset = effect.offset.map(|n| base.add(n.substitute(number)));
            let release_offset = base.add(
                effect
                    .release_offset
                    .unwrap_or(Num::ZERO)
                    .substitute(number),
            );
            let effect = Effect { offset, ..effect };
            if let Some(proof) = &mut self.proof {
                proof.indirect(state, arg, &targets, effect, arg_span, false);
            }
            self.indirect(state, &targets, via, effect, arg_span)?;
            if effect.initializes {
                if let Some(t) = unique_owner(&targets) {
                    initialized.push((t, offset.unwrap_or_default()));
                }
            }
            if let Some(mode) = effect.mode() {
                for &t in &targets {
                    if !matches!(t, Target::Local(_) | Target::Argument(_) | Target::Heap(_)) {
                        continue;
                    }
                    if let Some(previous) = peers.insert((t, offset), mode) {
                        if let Some(proof) = &mut self.proof {
                            proof.borrow(
                                arg_span,
                                proof::Predicate::CompatibleArguments {
                                    object: t.into(),
                                    argument: param,
                                },
                                previous == Mode::Shared && mode == Mode::Shared,
                                false,
                            );
                        }
                        if previous == Mode::Exclusive || mode == Mode::Exclusive {
                            self.report(BorrowConflict, span, via, || "overlapping pointer arguments require exclusive access in this call".into());
                        }
                    }
                }
            }
            if effect.may_free && summary.resize_from != Some(param) {
                releases.push((targets, via, arg_span, effect.consumes, release_offset));
            }
        }
        for (targets, via, arg_span, definite, offset) in releases {
            self.release(state, &targets, via, arg_span, definite, offset);
        }
        // Arguments are simultaneous loans. A write through one must not
        // retroactively initialize the input of another.
        for (t, offset) in initialized {
            state.initialize(t, offset);
        }
        Ok(())
    }
}

fn unique_owner(targets: &Targets) -> Option<Target> {
    let mut owners = targets
        .iter()
        .copied()
        .filter(|t| matches!(t, Target::Local(_) | Target::Argument(_) | Target::Heap(_)));
    let first = owners.next()?;
    owners.next().is_none().then_some(first)
}
