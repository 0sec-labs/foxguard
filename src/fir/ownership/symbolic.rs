//! A reduced product of integer intervals and sparse input differences.
//! Inputs are immutable symbols, not local slots: assigning to a parameter
//! does not change the meaning of a previously captured allocation size.
use super::*;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct Interval {
    pub lo: i64,
    pub hi: i64,
}

impl Interval {
    pub const TOP: Self = Self {
        lo: i32::MIN as i64,
        hi: i32::MAX as i64,
    };

    pub fn point(n: i64) -> Self {
        Self { lo: n, hi: n }
    }

    pub fn intersect(self, rhs: Self) -> Option<Self> {
        let lo = self.lo.max(rhs.lo);
        let hi = self.hi.min(rhs.hi);
        (lo <= hi).then_some(Self { lo, hi })
    }

    pub fn hull(self, rhs: Self) -> Self {
        Self {
            lo: self.lo.min(rhs.lo),
            hi: self.hi.max(rhs.hi),
        }
    }

    pub fn number(self) -> Num {
        if self.lo == self.hi {
            Num::Const(self.lo)
        } else {
            Num::Range(self)
        }
    }

    pub fn arithmetic(self, op: Binary, rhs: Self) -> Self {
        // Do endpoint math in i128; never wrap a bound and accidentally
        // declare a feasible path unreachable.
        let (a, b, c, d) = (
            self.lo as i128,
            self.hi as i128,
            rhs.lo as i128,
            rhs.hi as i128,
        );
        let (lo, hi) = match op {
            Binary::Add => (a + c, b + d),
            Binary::Sub => (a - d, b - c),
            Binary::Mul => (
                (a * c).min(a * d).min(b * c).min(b * d),
                (a * c).max(a * d).max(b * c).max(b * d),
            ),
            Binary::Div if c > 0 || d < 0 => (
                (a / c).min(a / d).min(b / c).min(b / d),
                (a / c).max(a / d).max(b / c).max(b / d),
            ),
            Binary::Rem if c == d && c != 0 => {
                let limit = c.abs() - 1;
                (a.min(0).max(-limit), b.max(0).min(limit))
            }
            Binary::BitAnd if c == d && c >= 0 => (0, c),
            _ => return Self::TOP,
        };
        if lo < i64::MIN as i128 || hi > i64::MAX as i128 {
            Self::TOP
        } else {
            Self {
                lo: lo as i64,
                hi: hi as i64,
            }
        }
    }

    // Jump to a guard threshold on a growing back edge, then to the
    // corresponding extreme if it is crossed. No iteration-count cutoff.
    pub fn widen(self, next: Self, threshold: Option<Self>) -> Self {
        let mut result = self.hull(next);
        if result.lo < self.lo {
            result.lo = threshold
                .filter(|r| r.lo <= result.lo)
                .map_or(i64::MIN, |r| r.lo);
        }
        if result.hi > self.hi {
            result.hi = threshold
                .filter(|r| r.hi >= result.hi)
                .map_or(i64::MAX, |r| r.hi);
        }
        result
    }
}

impl Num {
    pub fn interval(self) -> Option<Interval> {
        match self {
            Num::Const(n) => Some(Interval::point(n)),
            Num::Range(r) => Some(r),
            _ => None,
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct Facts {
    inputs: BTreeMap<usize, Interval>,
    // (x,y) -> k means x - y <= k. Keep only common facts at merges.
    differences: BTreeMap<(usize, usize), i64>,
    excluded: BTreeSet<(usize, i64)>,
}

impl Facts {
    pub fn cost(&self) -> usize {
        self.inputs.len() + self.differences.len() + self.excluded.len()
    }

    pub fn join(&mut self, other: &Self) -> bool {
        let before = self.cost();
        let mut changed = false;
        self.inputs.retain(|id, r| {
            let Some(rhs) = other.inputs.get(id) else {
                return false;
            };
            let next = r.hull(*rhs);
            changed |= *r != next;
            *r = next;
            true
        });
        self.differences.retain(|key, d| {
            let Some(&rhs) = other.differences.get(key) else {
                return false;
            };
            changed |= rhs > *d;
            *d = rhs.max(*d);
            true
        });
        self.excluded.retain(|v| other.excluded.contains(v));
        changed || before != self.cost()
    }

    pub(super) fn snapshot(&self) -> proof::EntryFacts {
        proof::EntryFacts {
            inputs: self
                .inputs
                .iter()
                .map(|(&id, r)| (id, r.lo, r.hi))
                .collect(),
            differences: self
                .differences
                .iter()
                .map(|(&(i, j), &d)| (i, j, d))
                .collect(),
            excluded: self.excluded.iter().copied().collect(),
            scalars: Vec::new(),
            pointers: Vec::new(),
        }
    }

    pub(super) fn input(&self, p: usize) -> Interval {
        self.inputs.get(&p).copied().unwrap_or(Interval::TOP)
    }

    pub fn range(&self, n: Num) -> Interval {
        match n {
            Num::Param(p, a, b) => {
                // The product in a normalized affine expression need not be
                // an FIR value. Rounding it to TOP before adding the bias can
                // exclude even zero after cancellation. Fuse in i128 first.
                let input = self.input(p);
                let endpoint = |x: i64| {
                    let y = i128::from(a) * i128::from(x) + i128::from(b);
                    y.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
                };
                let (l, r) = (endpoint(input.lo), endpoint(input.hi));
                Interval {
                    lo: l.min(r),
                    hi: l.max(r),
                }
            }
            _ => n.interval().unwrap_or(Interval::TOP),
        }
    }

    /// Upper bound for `a-b`, retaining correlation when independent
    /// intervals would lose it (e.g. i < n, with both values unbounded).
    pub fn difference(&self, a: Num, b: Num) -> i64 {
        let mut upper = self.range(a).hi.saturating_sub(self.range(b).lo);
        if let (Num::Param(x, 1, c), Num::Param(y, 1, d)) = (a, b) {
            let bound = if x == y {
                Some(0)
            } else {
                self.differences.get(&(x, y)).copied()
            };
            if let Some(k) = bound {
                if let Some(v) = k.checked_add(c).and_then(|v| v.checked_sub(d)) {
                    upper = upper.min(v);
                }
            }
        }
        upper
    }

    pub fn assume_order(&mut self, a: Num, b: Num, strict: bool) -> bool {
        // a <= b - gap
        let gap = i64::from(strict);
        if self.difference(b, a) < gap {
            return false;
        }
        if let (Num::Param(x, 1, c), Num::Param(y, 1, d)) = (a, b) {
            if x != y {
                if let Some(k) = d.checked_sub(c).and_then(|v| v.checked_sub(gap)) {
                    self.differences
                        .entry((x, y))
                        .and_modify(|old| *old = (*old).min(k))
                        .or_insert(k);
                }
            }
        }
        true
    }

    pub fn exclude(&mut self, n: Num, value: i64) {
        if let Num::Param(p, 1, b) = n {
            if let Some(v) = value.checked_sub(b) {
                self.excluded.insert((p, v));
            }
        }
    }

    pub fn constrain(&mut self, n: Num, range: Interval) -> bool {
        let Num::Param(p, scale, bias) = n else {
            return true;
        };
        let (lo, hi) = match scale {
            1 => (range.lo.saturating_sub(bias), range.hi.saturating_sub(bias)),
            -1 => (bias.saturating_sub(range.hi), bias.saturating_sub(range.lo)),
            _ => return true,
        };
        let old = self.inputs.get(&p).copied().unwrap_or(Interval::TOP);
        let Some(mut narrowed) = old.intersect(Interval { lo, hi }) else {
            return false;
        };
        while self.excluded.contains(&(p, narrowed.lo)) {
            narrowed.lo += 1;
        }
        while self.excluded.contains(&(p, narrowed.hi)) {
            narrowed.hi -= 1;
        }
        if narrowed.lo > narrowed.hi {
            return false;
        }
        self.inputs.insert(p, narrowed);
        true
    }
}
