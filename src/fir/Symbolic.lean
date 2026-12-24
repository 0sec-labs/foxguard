import Arithmetic

namespace Foxguard.FIR.Symbolic

-- A bottom interval (lo > hi) has no concrete inhabitants. This avoids a
-- second, unrelated reachability flag in the logical rules.
def widen (old incoming : Interval) (threshold : Option Interval) : Interval :=
  let both := hull old incoming
  let fallback : Interval := ⟨-9223372036854775808, 9223372036854775807⟩
  let t := threshold.getD fallback
  ⟨if both.lo < old.lo then (if t.lo ≤ both.lo then t.lo else fallback.lo) else both.lo,
   if old.hi < both.hi then (if both.hi ≤ t.hi then t.hi else fallback.hi) else both.hi⟩

theorem widen_sound {a b : Interval} {x : Int} (t : Option Interval)
    (valid : top.contains x) (h : a.contains x ∨ b.contains x) : (widen a b t).contains x := by
  have both := hull_sound h
  simp only [widen, Interval.contains, top] at valid both ⊢
  constructor <;> split <;> first | omega | (split <;> omega)

def exclude (a : Interval) (k : Int) : Interval :=
  ⟨if a.lo = k then k + 1 else a.lo, if a.hi = k then k - 1 else a.hi⟩

theorem exclude_sound {a : Interval} {x k : Int} (h : a.contains x) (ne : x ≠ k) :
    (exclude a k).contains x := by
  simp only [exclude, Interval.contains] at h ⊢
  constructor <;> split <;> omega

-- Only singleton opposite operands may exclude a point on !=. A pair of
-- equal non-singleton ranges need not denote the same concrete value.
def diseq (a b : Interval) : Interval := if b.lo = b.hi then exclude a b.lo else a

theorem diseq_sound {a b : Interval} {x y : Int} (hx : a.contains x) (hy : b.contains y)
    (ne : x ≠ y) : (diseq a b).contains x := by
  unfold diseq; split
  · apply exclude_sound hx; unfold Interval.contains at hy; omega
  · exact hx

inductive Comparison where
  | eq | ne | lt | le | gt | ge

def Comparison.op : Comparison → Binary
  | .eq => .eq | .ne => .ne | .lt => .lt | .le => .le | .gt => .gt | .ge => .ge

def Comparison.negate : Comparison → Comparison
  | .eq => .ne | .ne => .eq | .lt => .ge | .le => .gt | .gt => .le | .ge => .lt

def Comparison.holds (op : Comparison) (x y : Int) : Prop :=
  match op with
  | .eq => x = y | .ne => x ≠ y | .lt => x < y | .le => x ≤ y | .gt => x > y | .ge => x ≥ y

def order (a b : Interval) (gap : Int) : Interval × Interval :=
  (⟨a.lo, min a.hi (b.hi - gap)⟩, ⟨max b.lo (a.lo + gap), b.hi⟩)

def refine (op : Comparison) (a b : Interval) : Interval × Interval :=
  match op with
  | .eq => (meet a b, meet a b)
  | .ne => let l := diseq a b; (l, diseq b l)
  | .lt => order a b 1
  | .le => order a b 0
  | .gt => (order b a 1).swap
  | .ge => (order b a 0).swap

def taken (op : Comparison) (yes : Bool) := if yes then op else op.negate

theorem branch_holds {op : Comparison} {x y : Int} {yes : Bool}
    (test : (binary op.op (.int x) (.int y) >>= Value.truth) = .ok yes) :
    (taken op yes).holds x y := by
  cases op <;> cases yes <;>
    simp [Comparison.op, binary, arithmetic, Value.truth, bit, taken, Comparison.negate,
      Comparison.holds, bind, Except.bind, pure, Except.pure] at test ⊢ <;>
    exact test

theorem refine_sound {op : Comparison} {a b : Interval} {x y : Int}
    (hx : a.contains x) (hy : b.contains y) (guard : op.holds x y) :
    (refine op a b).1.contains x ∧ (refine op a b).2.contains y := by
  cases op
  case ne =>
    have l := diseq_sound hx hy guard
    exact ⟨l, diseq_sound hy l (Ne.symm guard)⟩
  all_goals
    simp only [Comparison.holds, refine, meet, order, Prod.swap, Interval.contains] at *
    omega

theorem prune_sound {op : Comparison} {a b : Interval} {x y : Int} {yes : Bool}
    (hx : a.contains x) (hy : b.contains y)
    (bottom : let r := refine (taken op yes) a b; r.1.hi < r.1.lo ∨ r.2.hi < r.2.lo) :
    (binary op.op (.int x) (.int y) >>= Value.truth) ≠ .ok yes := by
  intro e
  have h := refine_sound hx hy (branch_holds (op := op) e)
  simp only [Interval.contains] at h
  omega

-- Original inputs are immutable. Replacing or invalidating a local is not
-- permission to rewrite earlier symbolic expressions in terms of that slot.
abbrev Env := Nat → Int
structure Facts where
  range : Nat → Interval
  difference : Nat → Nat → Option Int
  excluded : Nat → Int → Prop

def Facts.models (f : Facts) (ρ : Env) : Prop :=
  (∀ i, (f.range i).contains (ρ i)) ∧
  (∀ i j k, f.difference i j = some k → ρ i - ρ j ≤ k) ∧
  (∀ i v, f.excluded i v → ρ i ≠ v)

def Facts.join (f g : Facts) : Facts where
  range i := hull (f.range i) (g.range i)
  difference i j := do return max (← f.difference i j) (← g.difference i j)
  excluded i v := f.excluded i v ∧ g.excluded i v

theorem join_sound {f g : Facts} {ρ : Env} (h : f.models ρ ∨ g.models ρ) :
    (f.join g).models ρ := by
  refine ⟨fun i => hull_sound (h.imp (fun v => v.1 i) (fun v => v.1 i)), ?_, ?_⟩
  · intro i j k e
    cases l : f.difference i j <;> cases r : g.difference i j <;> simp [Facts.join, l, r] at e
    rcases h with h | h
    · have := h.2.1 i j _ l; omega
    · have := h.2.1 i j _ r; omega
  · intro i v e
    exact h.elim (fun m => m.2.2 i v e.1) (fun m => m.2.2 i v e.2)

def Facts.record (f : Facts) (p q : Nat) (k : Int) : Facts :=
  { f with difference := fun i j =>
      if i = p ∧ j = q then some (min k ((f.difference i j).getD k)) else f.difference i j }

theorem order_sound {f : Facts} {ρ : Env} (m : f.models ρ) {p q : Nat} {c d gap : Int}
    (h : ρ p + c + gap ≤ ρ q + d) : (f.record p q (d - c - gap)).models ρ := by
  refine ⟨m.1, ?_, m.2.2⟩
  intro i j k e
  simp only [Facts.record] at e
  split at e
  · rename_i pair
    rcases pair with ⟨rfl, rfl⟩
    cases old : f.difference i j with
    | none => simp [old] at e; omega
    | some v => have := m.2.1 i j v old; simp [old] at e; omega
  · exact m.2.1 i j k e

def difference (f : Facts) (p q : Nat) (c d : Int) : Int :=
  let independent := (f.range p).hi + c - ((f.range q).lo + d)
  let correlated := if p = q then some 0 else f.difference p q
  match correlated with
  | none => independent
  | some k => min independent (k + c - d)

theorem difference_sound {f : Facts} {ρ : Env} (m : f.models ρ) (p q : Nat) (c d : Int) :
    (ρ p + c) - (ρ q + d) ≤ difference f p q c d := by
  have upper := (m.1 p).2
  have lower := (m.1 q).1
  by_cases eq : p = q
  · subst q; simp [difference]; omega
  · cases h : f.difference p q with
    | none => simp [difference, eq, h]; omega
    | some k => have := m.2.1 p q k h; simp [difference, eq, h]; omega

theorem constrain_input {a : Interval} {x bias : Int} (reverse : Bool)
    (h : a.contains ((if reverse then -1 else 1) * x + bias)) :
    Interval.contains (if reverse then ⟨bias - a.hi, bias - a.lo⟩
                       else ⟨a.lo - bias, a.hi - bias⟩) x := by
  cases reverse <;> simp [Interval.contains] at h ⊢ <;> omega

-- Affine rewrites retain input identity, including exact division only when
-- both the slope and the intercept are divisible by the constant divisor.
theorem affine_add (x a b c d : Int) :
    (a*x+b) + (c*x+d) = (a+c)*x + (b+d) := by rw [Int.add_mul]; omega

theorem affine_scale (x a b k : Int) :
    (a*x+b)*k = (a*k)*x + b*k := by
  rw [Int.add_mul, Int.mul_assoc, Int.mul_comm x k, ← Int.mul_assoc]

theorem affine_div (x a b k : Int) (pos : 0 < k) (ha : k ∣ a) (hb : k ∣ b) :
    (a*x+b).tdiv k = a.tdiv k*x + b.tdiv k := by
  have h : (a.tdiv k*x + b.tdiv k)*k = a*x + b := by
    rw [Int.add_mul, Int.mul_assoc, Int.mul_comm x k, ← Int.mul_assoc,
        Int.tdiv_mul_cancel ha, Int.tdiv_mul_cancel hb]
  rw [← h, Int.mul_tdiv_cancel _ (by omega : k ≠ 0)]

-- A machine invariant at program points is inductive if it covers entry
-- and every running successor. Loops need no bound or termination argument.
abbrev Invariant := Machine → Prop

theorem reachable_sound {p : Program} {s t : Machine} {inv : Invariant}
    (entry : inv s) (closed : ∀ u v, inv u → step p u = .running v → inv v)
    (reach : Reaches p s (.running t)) : inv t := by
  obtain ⟨n, h⟩ := (reaches_iff_run p s (.running t)).1 reach
  clear reach
  induction n generalizing s with
  | zero => cases h; exact entry
  | succ n ih =>
    rw [run] at h
    cases e : step p s with
    | running v => rw [e] at h; exact ih (closed s v entry e) h
    | done _ _ | fault _ => rw [e] at h; contradiction

-- Bridge the local rules to actual FIR instruction and edge events, rather
-- than a second mathematical evaluator with different integer semantics.
theorem binary_eval_sound {p : Program} {s t : Machine} {l r : Nat} {x y : Int}
    {a b : Interval} {op : Binary} (left : s.value l = .ok (.int x))
    (right : s.value r = .ok (.int y)) (hx : a.contains x) (hy : b.contains y)
    (valid : top.contains y)
    (ev : evaluate p s .int (.binary op l r) = .ok (.running t)) :
    ∃ z, t.value s.frame.values.size = .ok (.int z) ∧ (transfer op a b).contains z := by
  cases e : binary op (.int x) (.int y) with
  | error why => simp [evaluate, left, right, e, bind, Except.bind] at ev
  | ok v =>
    simp only [evaluate, left, right, e, bind, Except.bind] at ev
    cases v with
    | int z =>
      cases ev
      refine ⟨z, ?_, transfer_sound hx hy valid e⟩
      simp [Machine.value, lookup, get, liveValue, bind, Except.bind, pure, Except.pure]
    | _ => cases ev

theorem branch_step_sound {s : Machine} {f : Func} {cond yes no : Nat} {op : Comparison}
    {x y : Int} {a b : Interval} {v : Value} {truth : Bool}
    (hx : a.contains x) (hy : b.contains y) (compared : binary op.op (.int x) (.int y) = .ok v)
    (read : s.value cond = .ok v) (chosen : v.truth = .ok truth) :
    terminate f s (.branch cond yes no) = .ok (jump s (if truth then yes else no)) ∧
    (refine (taken op truth) a b).1.contains x ∧ (refine (taken op truth) a b).2.contains y := by
  constructor
  · simp [terminate, read, chosen, bind, Except.bind, pure, Except.pure]
  · exact refine_sound hx hy (branch_holds (op := op) (by rw [compared]; exact chosen))

-- A derivation records how a path obtained a range. The leaves are FIR
-- constants, successful machine inputs, or conservative unknown values. In
-- particular there is no constructor "the analyzer said x lies in r".
inductive InRange : Int → Interval → Prop where
  | literal (x) : InRange x ⟨x, x⟩
  | input {x} : signed x = .ok (.int x) → InRange x top
  | image {x a b r out} : InRange x r → affineRange r out a b →
      signed (a*x+b) = .ok (.int (a*x+b)) → InRange (a*x+b) out
  | compute {x y z a b op} : InRange x a → InRange y b → signed y = .ok (.int y) →
      binary op (.int x) (.int y) = .ok (.int z) → InRange z (transfer op a b)
  | branch {x y a b} (op : Comparison) (yes right : Bool) :
      InRange x a → InRange y b →
      (binary op.op (.int x) (.int y) >>= Value.truth) = .ok yes →
      InRange (if right then y else x)
        (if right then (refine (taken op yes) a b).2 else (refine (taken op yes) a b).1)
  | merge {x a b} (right : Bool) : InRange x (if right then b else a) → InRange x (hull a b)
  | loop {x a b t} (right : Bool) : InRange x (if right then b else a) →
      signed x = .ok (.int x) → InRange x (widen a b t)

theorem signed_top {x : Int} (h : signed x = .ok (.int x)) : top.contains x := by
  unfold signed at h
  split at h
  · assumption
  · contradiction

theorem InRange.sound {x : Int} {r : Interval} (d : InRange x r) : r.contains x := by
  induction d with
  | literal => exact ⟨Int.le_refl _, Int.le_refl _⟩
  | input e => exact signed_top e
  | image _ cert e ih =>
    have h := signed_top e
    simp only [Interval.contains, top] at h
    exact cert.2 _ ih (by omega) (by omega)
  | compute _ _ valid ev l r => exact transfer_sound l r (signed_top valid) ev
  | branch op yes right _ _ e l r =>
    have keep := refine_sound l r (branch_holds (op := op) e)
    cases right
    · exact keep.1
    · exact keep.2
  | merge right _ ih =>
    apply hull_sound
    cases right
    · exact .inl ih
    · exact .inr ih
  | loop right _ e ih =>
    apply widen_sound _ (signed_top e)
    cases right
    · exact .inl ih
    · exact .inr ih

-- Discharge the three premises of the machine's bounds theorem from
-- symbolic derivations, not by postulating numeric membership at the use.
theorem derived_index {a b d : Interval} {i n : Int} {past safe : Bool}
    (index : InRange i a) (len : InRange n b) (delta : InRange (i-n) d)
    (cert : bounds a b d past safe) :
    checkIndex i n past = if safe then .ok i.toNat else .error .outOfBounds :=
  certifiedIndex cert ⟨index.sound, len.sound, delta.sound⟩

theorem derived_allocation {r : Interval} {b : Int} {safe : Bool} (bytes : InRange b r)
    (cert : allocation r ⟨4, 4294967295⟩ safe) :
    checkBytes b = if safe then .ok (b.toNat / 4) else .error .invalidSize :=
  certifiedSize cert bytes.sound

end Foxguard.FIR.Symbolic
