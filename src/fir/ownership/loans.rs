//! A pointer's current contents are borrowed until their last use, not the
//! closing brace. A future write requires exclusivity; reads can share.
use super::*;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Mode {
    Shared,
    Exclusive,
}

impl Effect {
    pub(super) fn mode(self) -> Option<Mode> {
        if self.write {
            Some(Mode::Exclusive)
        } else if self.read {
            Some(Mode::Shared)
        } else {
            None
        }
    }
}

pub(super) type Loans = BTreeMap<usize, Mode>;

/// Compute loans live at each block exit by propagating the demands of
/// reachable successors. Kills are applied before crossing an assignment.
pub(super) fn solve(
    f: &Function<'_>,
    graph: &[flow::Entry],
    summaries: &[Summary],
    budget: &mut Budget,
) -> Result<Vec<Loans>, Diagnostic> {
    let mut predecessors = vec![Vec::new(); graph.len()];
    let mut work = VecDeque::new();
    let mut queued = vec![false; graph.len()];
    for (i, entry) in graph.iter().enumerate().rev() {
        if entry.state.is_some() {
            work.push_back(i);
            queued[i] = true;
            for &next in &entry.successors {
                predecessors[next].push(i);
            }
        }
    }
    let mut exits = vec![Loans::new(); graph.len()];
    while let Some(i) = work.pop_front() {
        queued[i] = false;
        let block = &f.blocks[i];
        budget.charge(
            block.terminator.span,
            1 + block.instructions.len() + exits[i].len(),
        )?;
        let entry = Cursor::backward(block, &exits[i], summaries, false).active;
        for &pred in &predecessors[i] {
            let mut changed = false;
            for (&local, &mode) in &entry {
                if exits[pred].get(&local) < Some(&mode) {
                    exits[pred].insert(local, mode);
                    changed = true;
                }
            }
            if changed && !queued[pred] {
                queued[pred] = true;
                work.push_back(pred);
            }
        }
    }
    Ok(exits)
}

/// Log only changes, not a full copy of the loan set per instruction. During
/// forward replay, undo each reverse step to recover the loans *after* it.
pub(super) struct Cursor {
    pub active: Loans,
    changes: Vec<(usize, usize, Option<Mode>)>,
}

impl Cursor {
    pub fn backward(block: &Block, exit: &Loans, summaries: &[Summary], record: bool) -> Self {
        let mut active = exit.clone();
        let mut changes = Vec::new();
        for (index, i) in block.instructions.iter().enumerate().rev() {
            let mut change = |local: usize, need: Option<Mode>| {
                let old = active.get(&local).copied();
                if let Some(mode) = need {
                    if old >= need {
                        return old;
                    }
                    active.insert(local, mode);
                } else if old.is_some() {
                    active.remove(&local);
                } else {
                    return None;
                }
                if record {
                    changes.push((index, local, old));
                }
                old
            };
            match &i.action {
                Action::Live { local } | Action::Dead { local } => {
                    change(local.0, None);
                }
                Action::Store {
                    place: Place::Local(local),
                    value,
                } => {
                    if let Some(mode) = change(local.0, None) {
                        // Propagate through copies and identity-like calls
                        // only when their result will actually be used.
                        if let Expr::Call { function, args } = expr(block, *value) {
                            for target in &summaries[function.0].returned {
                                if let Target::Argument(p) = *target {
                                    if let Some(src) = holder(block, args[p]) {
                                        change(src, Some(mode));
                                    }
                                }
                            }
                        } else if let Some(src) = holder(block, *value) {
                            change(src, Some(mode));
                        }
                    }
                }
                Action::Store {
                    place: Place::Indirect(v),
                    ..
                } => {
                    if let Some(p) = holder(block, *v) {
                        change(p, Some(Mode::Exclusive));
                    }
                }
                Action::Eval {
                    expr:
                        Expr::Read {
                            place: Place::Indirect(v),
                        },
                    ..
                } => {
                    if let Some(p) = holder(block, *v) {
                        change(p, Some(Mode::Shared));
                    }
                }
                Action::Eval {
                    expr: Expr::Call { function, args },
                    ..
                } => {
                    for (&arg, effect) in args.iter().zip(&summaries[function.0].params) {
                        if let (Some(p), Some(mode)) = (holder(block, arg), effect.mode()) {
                            change(p, Some(mode));
                        }
                    }
                }
                _ => {}
            }
        }
        Self { active, changes }
    }

    pub fn advance(&mut self, index: usize) {
        while self.changes.last().is_some_and(|c| c.0 == index) {
            let (_, local, old) = self.changes.pop().unwrap();
            if let Some(mode) = old {
                self.active.insert(local, mode);
            } else {
                self.active.remove(&local);
            }
        }
    }
}
