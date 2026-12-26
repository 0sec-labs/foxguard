//! Affine terms preserve input identity; intervals represent sets of
//! possible values when an exact term no longer survives a control-flow join.
use super::*;

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Num {
    Const(i64),
    Param(usize, i64, i64),
    Range(Interval),
    #[default]
    Unknown,
}

impl Serialize for Num {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        Facts::default().term(*self).serialize(serializer)
    }
}

impl Num {
    pub const ZERO: Self = Self::Const(0);

    pub fn join(self, other: Self) -> Self {
        if self == other {
            self
        } else {
            Self::Unknown
        }
    }

    pub fn add(self, other: Self) -> Self {
        use Num::*;
        match (self, other) {
            (Range(r), n) | (n, Range(r)) => n
                .interval()
                .map_or(Unknown, |s| r.arithmetic(Binary::Add, s).number()),
            (Const(a), Const(b)) => a.checked_add(b).map_or(Unknown, Const),
            (Param(p, a, b), Const(c)) | (Const(c), Param(p, a, b)) => {
                b.checked_add(c).map_or(Unknown, |v| Param(p, a, v))
            }
            (Param(p, a, b), Param(q, c, d)) if p == q => {
                match (a.checked_add(c), b.checked_add(d)) {
                    (Some(0), Some(k)) => Const(k),
                    (Some(m), Some(k)) => Param(p, m, k),
                    _ => Unknown,
                }
            }
            _ => Unknown,
        }
    }

    pub fn scale(self, k: i64) -> Self {
        use Num::*;
        match self {
            Const(a) => a.checked_mul(k).map_or(Unknown, Const),
            Range(r) => r.arithmetic(Binary::Mul, Interval::point(k)).number(),
            Param(p, a, b) => match (a.checked_mul(k), b.checked_mul(k)) {
                (Some(0), Some(v)) => Const(v),
                (Some(m), Some(v)) => Param(p, m, v),
                _ => Unknown,
            },
            Unknown => Unknown,
        }
    }

    pub fn binary(self, op: Binary, rhs: Self) -> Self {
        use Num::*;
        match (op, self, rhs) {
            (Binary::Add, l, r) => l.add(r),
            (Binary::Sub, l, r) => l.add(r.scale(-1)),
            (Binary::Mul, Const(k), v) | (Binary::Mul, v, Const(k)) => v.scale(k),
            (Binary::Div, Const(a), Const(b)) => a.checked_div(b).map_or(Unknown, Const),
            (Binary::Rem, Const(a), Const(b)) => a.checked_rem(b).map_or(Unknown, Const),
            (Binary::Div, Param(p, a, b), Const(k)) if k > 0 && a % k == 0 && b % k == 0 => {
                Param(p, a / k, b / k)
            }
            (Binary::Rem | Binary::BitAnd, _, Const(k)) => self
                .interval()
                .unwrap_or(Interval::TOP)
                .arithmetic(op, Interval::point(k))
                .number(),
            (Binary::Div | Binary::Mul, _, _) => match (self.interval(), rhs.interval()) {
                (Some(a), Some(b)) => a.arithmetic(op, b).number(),
                _ => Unknown,
            },
            _ => Unknown,
        }
    }

    pub fn substitute(self, arg: impl Fn(usize) -> Self) -> Self {
        match self {
            Self::Param(p, a, b) => arg(p).scale(a).add(Self::Const(b)),
            _ => self,
        }
    }

    pub fn outside(self, len: Self, allow_end: bool) -> bool {
        matches!(self, Self::Const(n) if n < 0)
            || matches!(self.binary(Binary::Sub,len), Self::Const(d) if d > 0 || (!allow_end && d == 0))
    }
}

pub(super) fn merge_num(dest: &mut Option<Num>, value: Num) {
    *dest = Some(dest.map_or(value, |old| old.join(value)));
}

/// No allocation proportional to the size in the input program. A zeroed
/// prefix and individual writes are definite facts, intersected on joins.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct Region {
    pub len: Num,
    prefix: i64,
    writes: BTreeSet<Num>,
}

impl Region {
    pub fn new(len: Num, zeroed: bool) -> Self {
        Self {
            len,
            prefix: if zeroed { i64::MAX } else { 0 },
            writes: BTreeSet::new(),
        }
    }
    pub fn cost(&self) -> usize {
        1 + self.writes.len()
    }
    pub fn initialized(&self, at: Num) -> bool {
        self.prefix == i64::MAX
            || at
                .interval()
                .is_some_and(|r| r.lo >= 0 && r.hi < self.prefix)
            || self.writes.contains(&at)
    }

    pub fn covers_prefix(&self, end: i64) -> bool {
        self.prefix >= end
    }

    pub fn extend_prefix(&mut self, end: i64) {
        self.prefix = self.prefix.max(end);
    }
    pub fn write(&mut self, at: Num) {
        // A write at *one* position in an interval does not fill that interval.
        if matches!(at, Num::Const(_) | Num::Param(..))
            && !self.initialized(at)
            && !at.outside(self.len, false)
        {
            self.writes.insert(at);
            while self.prefix < i64::MAX && self.writes.remove(&Num::Const(self.prefix)) {
                self.prefix += 1;
            }
        }
    }
    pub fn resize(&mut self, len: Num) {
        if let Num::Const(n) = self.len {
            self.prefix = self.prefix.min(n);
        } else if self.len != len {
            self.prefix = 0;
        }
        if let Num::Const(n) = len {
            self.prefix = self.prefix.min(n);
        }
        self.writes.retain(|at| !at.outside(len, false));
        self.len = len;
    }
    pub fn join(&mut self, other: &Self) -> bool {
        let before = (self.len, self.prefix, self.writes.len());
        self.len = self.len.join(other.len);
        self.prefix = self.prefix.min(other.prefix);
        self.writes.retain(|at| other.initialized(*at));
        before != (self.len, self.prefix, self.writes.len())
    }
    pub fn substitute(&self, arg: impl Fn(usize) -> Num) -> Self {
        let mut result = Self::new(self.len.substitute(&arg), false);
        result.prefix = self.prefix;
        for &at in &self.writes {
            result.write(at.substitute(&arg));
        }
        result
    }
}
