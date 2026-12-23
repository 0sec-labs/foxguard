//! Constraint transfer on FIR edges. Only immutable input symbols are
//! correlated across statements; mutable local ranges die on every write.
use super::*;

fn integer(block: &Block, v: ValueId) -> bool {
    matches!(
        block.instructions[v.0].action,
        Action::Eval { ty: Type::Int, .. }
    )
}

fn local(block: &Block, v: ValueId) -> Option<usize> {
    match expr(block, v) {
        Expr::Read {
            place: Place::Local(id),
        } if integer(block, v) => Some(id.0),
        _ => None,
    }
}

/// DFS, not block numbering: break and short-circuit edges can go to a
/// lower-numbered block without closing a cycle.
pub(super) fn back_edges(f: &Function<'_>) -> BTreeSet<(usize, usize)> {
    let mut result = BTreeSet::new();
    let mut color = vec![0; f.blocks.len()];
    let mut stack = vec![(0, false)];
    while let Some((i, leaving)) = stack.pop() {
        if leaving {
            color[i] = 2;
            continue;
        }
        if color[i] != 0 {
            continue;
        }
        color[i] = 1;
        stack.push((i, true));
        for next in f.blocks[i].terminator.edge.successors() {
            if color[next.0] == 1 {
                result.insert((i, next.0));
            } else if color[next.0] == 0 {
                stack.push((next.0, false));
            }
        }
    }
    result
}

fn threshold(header: &Block) -> Option<(usize, Interval)> {
    let Edge::Branch { condition, .. } = header.terminator.edge else {
        return None;
    };
    let Expr::Binary { op, left, right } = *expr(header, condition) else {
        return None;
    };
    let Expr::Int { value } = *expr(header, right) else {
        return None;
    };
    let step = match op {
        Binary::Le => 1,
        Binary::Ge => -1,
        _ => 0,
    };
    Some((
        local(header, left)?,
        Interval::point(i64::from(value) + step),
    ))
}

impl State {
    pub(super) fn join_symbols(&mut self, other: &Self, header: Option<&Block>) -> bool {
        let mut changed = false;
        // The prefix relation is vacuous at i=0. It can therefore be
        // discovered on the first back edge, not just carried from entry.
        for &(t, id) in other.prefixes.keys() {
            if !self.prefixes.contains_key(&(t, id)) && self.covers(t, id) {
                self.prefixes.insert((t, id), false);
                changed = true;
            }
        }
        self.prefixes.retain(|&(t, id), written| {
            let keep = other.covers(t, id);
            let next = *written && other.prefixes.get(&(t, id)) == Some(&true);
            changed |= !keep || *written != next;
            *written = next;
            keep
        });
        let limit = header.and_then(threshold);
        self.numbers.retain(|id, current| {
            let Some(&incoming) = other.numbers.get(id) else {
                changed = true;
                return false;
            };
            if *current == incoming {
                return true;
            }
            let next = if *current == Num::Unknown || incoming == Num::Unknown {
                Num::Unknown
            } else {
                let old = self.facts.range(*current);
                let new = other.facts.range(incoming);
                if header.is_some() {
                    old.widen(new, limit.filter(|(p, _)| p == id).map(|(_, r)| r))
                        .number()
                } else {
                    old.hull(new).number()
                }
            };
            changed |= *current != next;
            *current = next;
            true
        });
        changed | self.facts.join(&other.facts)
    }

    fn covers(&self, t: Target, id: usize) -> bool {
        self.prefixes.contains_key(&(t, id))
            || self.regions.get(&t).is_some_and(|r| {
                self.numbers
                    .get(&id)
                    .is_some_and(|&n| r.covers_prefix(self.facts.range(n).hi))
            })
    }

    pub(super) fn record_write(
        &mut self,
        block: &Block,
        pointer: ValueId,
        t: Target,
        summaries: &[Summary],
    ) {
        let Expr::Offset {
            base,
            index,
            subtract: false,
        } = *expr(block, pointer)
        else {
            return;
        };
        let Some(id) = local(block, index) else {
            return;
        };
        if self.number(block, base, summaries) == Num::ZERO && self.covers(t, id) {
            self.prefixes.insert((t, id), true);
        }
    }

    pub(super) fn forget_scalar(&mut self, id: usize, increment: bool) {
        self.numbers.remove(&id);
        self.prefixes.retain(|&(_, counter), written| {
            if counter != id {
                return true;
            }
            let holds = increment && *written;
            *written = false;
            holds
        });
    }

    pub(super) fn kill_region(&mut self, target: Target) {
        self.prefixes.retain(|&(t, _), _| t != target);
    }

    pub(super) fn store_integer(&mut self, id: usize, block: &Block, value: ValueId, number: Num) {
        let increment = matches!(*expr(block,value), Expr::Binary { op: Binary::Add,left,right }
            if local(block,left) == Some(id) && matches!(expr(block,right), Expr::Int {value:1}));
        self.forget_scalar(id, increment);
        self.numbers.insert(id, number);
        self.uninitialized.remove(&id);
        self.promote_prefixes();
    }

    fn complete_prefix(&mut self, counter: usize, bound: Num) {
        if !matches!(bound, Num::Param(..)) {
            return;
        }
        for &(target, id) in self.prefixes.keys() {
            if id == counter {
                if let Some(region) = self.regions.get_mut(&target) {
                    if region.len == bound {
                        region.extend_prefix(i64::MAX);
                    }
                }
            }
        }
    }

    fn promote_prefixes(&mut self) {
        for (&(t, id), &written) in &self.prefixes {
            if let (Some(&n), Some(r)) = (self.numbers.get(&id), self.regions.get_mut(&t)) {
                let lower = self.facts.range(n).lo.saturating_add(i64::from(written));
                r.extend_prefix(lower.min(self.facts.range(r.len).hi));
            }
        }
    }

    fn constrain(&mut self, slot: Option<usize>, n: Num, range: Interval) -> bool {
        let Some(narrowed) = self.facts.range(n).intersect(range) else {
            return false;
        };
        if matches!(n, Num::Param(..)) {
            return self.facts.constrain(n, narrowed);
        }
        if let Some(id) = slot {
            self.numbers.insert(id, narrowed.number());
        }
        true
    }

    /// None delegates pointer truthiness to the provenance domain. Non-null
    /// pointers can have offset zero; never interpret that offset as false.
    pub(super) fn assume_integer(
        &mut self,
        block: &Block,
        condition: ValueId,
        truth: bool,
        summaries: &[Summary],
    ) -> Option<bool> {
        use Binary::*;
        if !integer(block, condition) {
            return None;
        }
        let (left, right, op) = match *expr(block, condition) {
            Expr::Binary {
                op: op @ (Eq | Ne | Lt | Le | Gt | Ge),
                left,
                right,
            } => {
                if !integer(block, left) || !integer(block, right) {
                    return None;
                }
                (left, Some(right), op)
            }
            _ => (condition, None, Ne),
        };
        let op = if truth {
            op
        } else {
            match op {
                Eq => Ne,
                Ne => Eq,
                Lt => Ge,
                Le => Gt,
                Gt => Le,
                Ge => Lt,
                _ => unreachable!(),
            }
        };
        let mut a = self.number(block, left, summaries);
        let mut b = right.map_or(Num::ZERO, |v| self.number(block, v, summaries));
        let mut x = local(block, left);
        let mut y = right.and_then(|v| local(block, v));
        if x.is_some() && x == y {
            return Some(matches!(op, Eq | Le | Ge));
        }
        if matches!(op, Gt | Ge) {
            std::mem::swap(&mut a, &mut b);
            std::mem::swap(&mut x, &mut y);
        }
        let mut l = self.facts.range(a);
        let mut r = self.facts.range(b);
        match op {
            Eq => {
                let Some(common) = l.intersect(r) else {
                    return Some(false);
                };
                if !self.facts.assume_order(a, b, false) || !self.facts.assume_order(b, a, false) {
                    return Some(false);
                }
                l = common;
                r = common;
            }
            Ne => {
                if self.facts.difference(a, b) <= 0 && self.facts.difference(b, a) <= 0 {
                    return Some(false);
                }
                if r.lo == r.hi {
                    self.facts.exclude(a, r.lo);
                    exclude_endpoint(&mut l, r.lo);
                }
                if l.lo == l.hi {
                    self.facts.exclude(b, l.lo);
                    exclude_endpoint(&mut r, l.lo);
                }
            }
            _ => {
                let strict = matches!(op, Lt | Gt);
                if !self.facts.assume_order(a, b, strict) {
                    return Some(false);
                }
                l.hi = l.hi.min(r.hi.saturating_sub(i64::from(strict)));
                r.lo = r.lo.max(l.lo.saturating_add(i64::from(strict)));
            }
        }
        if !self.constrain(x, a, l) || !self.constrain(y, b, r) {
            return Some(false);
        }
        // On the exit edge of a fill loop, `len <= i` plus the prefix
        // invariant establishes full initialization, even for runtime len.
        // Interval equality alone is not symbolic identity.
        if op != Ne {
            if let Some(id) = y {
                self.complete_prefix(id, a);
            }
            if op == Eq {
                if let Some(id) = x {
                    self.complete_prefix(id, b);
                }
            }
        }
        self.promote_prefixes();
        Some(true)
    }
}

fn exclude_endpoint(range: &mut Interval, value: i64) {
    if range.lo == value {
        range.lo = value.saturating_add(1);
    }
    if range.hi == value {
        range.hi = value.saturating_sub(1);
    }
}
