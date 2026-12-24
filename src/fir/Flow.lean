import Symbolic

/-! A numeric trace records the operands of successful FIR evaluations and
    the edges actually taken. Variables can denote original inputs, evals or
    mutable slots. A write invalidates all relations involving that slot; a
    separately saved input retains its identity. The abstract interpreter
    never sees concrete inputs, nondeterministic write values or test results
    other than the selected edge. -/
namespace Foxguard.FIR.Symbolic

def initial : Facts where
  range _ := top
  difference _ _ := none
  excluded _ _ := False

def Facts.put (f : Facts) (i : Nat) (r : Interval) : Facts where
  range j := if j = i then r else f.range j
  difference j k := if j = i ∨ k = i then none else f.difference j k
  excluded j v := j ≠ i ∧ f.excluded j v

def write (ρ : Env) (i : Nat) (x : Int) : Env := fun j => if j = i then x else ρ j

theorem put_sound {f : Facts} {ρ : Env} (m : f.models ρ) {i : Nat} {x : Int} {r : Interval}
    (hx : r.contains x) : (f.put i r).models (write ρ i x) := by
  refine ⟨?_, ?_, ?_⟩
  · intro j
    by_cases e : j = i
    · simpa [Facts.put, write, e] using hx
    · simpa [Facts.put, write, e] using m.1 j
  · intro j k d eq
    simp only [Facts.put] at eq
    split at eq
    · contradiction
    · rename_i neither
      simp only [not_or] at neither
      simpa [write, neither.1, neither.2] using m.2.1 j k d eq
  · intro j v h
    simpa [write, h.1] using m.2.2 j v h.2

def Facts.narrow (f : Facts) (i : Nat) (r : Interval) : Facts :=
  { f with range := fun j => if j = i then meet (f.range j) r else f.range j }

theorem narrow_sound {f : Facts} {ρ : Env} (m : f.models ρ) {i : Nat} {r : Interval}
    (h : r.contains (ρ i)) : (f.narrow i r).models ρ := by
  refine ⟨?_, m.2⟩
  intro j
  simp only [Facts.narrow]
  split
  · subst j; exact meet_iff.mpr ⟨m.1 i, h⟩
  · exact m.1 j

def Facts.excludePoint (f : Facts) (i : Nat) (other : Interval) : Facts :=
  { f with excluded := fun j x => f.excluded j x ∨ (j = i ∧ other.lo = other.hi ∧ x = other.lo) }

theorem excludePoint_sound {f : Facts} {ρ : Env} (m : f.models ρ) {i : Nat}
    {r : Interval} {y : Int} (hy : r.contains y) (ne : ρ i ≠ y) :
    (f.excludePoint i r).models ρ := by
  refine ⟨m.1, m.2.1, ?_⟩
  intro j v h
  rcases h with old | ⟨rfl, same, rfl⟩
  · exact m.2.2 j v old
  · unfold Interval.contains at hy; omega

def constrain (f : Facts) (op : Comparison) (i j : Nat) : Facts :=
  let (a,b) := refine op (f.range i) (f.range j)
  let g := (f.narrow i a).narrow j b
  match op with
  | .lt => g.record i j (-1)
  | .le => g.record i j 0
  | .gt => g.record j i (-1)
  | .ge => g.record j i 0
  | .eq => (g.record i j 0).record j i 0
  | .ne => (g.excludePoint i b).excludePoint j a

theorem constrain_sound {f : Facts} {ρ : Env} (m : f.models ρ) {op : Comparison} {i j : Nat}
    (guard : op.holds (ρ i) (ρ j)) : (constrain f op i j).models ρ := by
  have pair := refine_sound (m.1 i) (m.1 j) guard
  have g := narrow_sound (narrow_sound m pair.1) pair.2
  have record : ∀ {a b : Nat} {k : Int} {u : Facts}, u.models ρ → ρ a - ρ b ≤ k →
      (u.record a b k).models ρ := by
    intro a b k u sat h
    simpa using (order_sound sat (p := a) (q := b) (c := 0) (d := k) (gap := 0) (by omega))
  cases op
  case ne => exact excludePoint_sound (excludePoint_sound g pair.2 guard) pair.1 (Ne.symm guard)
  case eq =>
    unfold Comparison.holds at guard
    exact record (record g (a := i) (b := j) (k := 0) (by omega)) (a := j) (b := i) (k := 0) (by omega)
  all_goals
    simp only [Comparison.holds] at guard
    simp only [constrain]
    apply record g; omega

-- Fail only on a witnessed contradiction. An unrecorded difference bound
-- or a nonsingleton interval is not grounds for pruning an execution.
def feasible (f : Facts) (i j : Nat) : Bool :=
  decide ((f.range i).lo ≤ (f.range i).hi ∧ (f.range j).lo ≤ (f.range j).hi ∧
          0 ≤ difference f i j 0 0 + difference f j i 0 0)

theorem feasible_sound {f : Facts} {ρ : Env} (m : f.models ρ) (i j : Nat) :
    feasible f i j = true := by
  have a := m.1 i
  have b := m.1 j
  have ij := difference_sound m i j 0 0
  have ji := difference_sound m j i 0 0
  simp only [Interval.contains] at a b
  unfold feasible; apply decide_eq_true; omega

-- Merge a new incoming path with an existing block summary. Its old
-- approximation need not be correct to preserve the incoming execution.
def merge (old incoming : Facts) (back : Bool) (limits : Nat → Option Interval) : Facts :=
  let both := old.join incoming
  if back then { both with range := fun i => widen (old.range i) (incoming.range i) (limits i) }
  else both

def Valid (ρ : Env) : Prop := ∀ i, top.contains (ρ i)

theorem merge_sound {ρ : Env} {old incoming : Facts} (v : Valid ρ)
    (m : old.models ρ ∨ incoming.models ρ) (back : Bool) (limits : Nat → Option Interval) :
    (merge old incoming back limits).models ρ := by
  have h := join_sound m
  cases back
  · exact h
  · exact ⟨fun i => widen_sound _ (v i) (m.imp (fun a => a.1 i) (fun a => a.1 i)), h.2⟩

inductive Event where
  | literal (dst : Nat) (n : Int)
  | copy (dst src : Nat)
  | forget (dst : Nat)
  | binaryOp (dst : Nat) (op : Binary) (i j : Nat)
  | guard (op : Comparison) (i j : Nat) (yes : Bool)
  | join (old : Facts) (back : Bool) (limits : Nat → Option Interval)

def infer (f : Facts) : Event → Option Facts
  | .literal dst n => some (f.put dst ⟨n,n⟩)
  | .copy dst src => some (f.put dst (f.range src))
  | .forget dst => some (f.put dst top)
  | .binaryOp dst op i j => some (f.put dst (transfer op (f.range i) (f.range j)))
  | .guard op i j yes =>
    let next := constrain f (taken op yes) i j
    if feasible next i j then some next else none
  | .join old back limits => some (merge old f back limits)

-- Concrete events use the FIR checked integer operations. A call/alias
-- clobber may supply *any* new signed integer via forget, not merely zero.
inductive Executes (ρ : Env) : Event → Env → Prop where
  | literal (dst n) : signed n = .ok (.int n) → Executes ρ (.literal dst n) (write ρ dst n)
  | copy (dst src) : Executes ρ (.copy dst src) (write ρ dst (ρ src))
  | forget (dst n) : signed n = .ok (.int n) → Executes ρ (.forget dst) (write ρ dst n)
  | binaryOp (dst op i j n) : binary op (.int (ρ i)) (.int (ρ j)) = .ok (.int n) →
      signed n = .ok (.int n) → Executes ρ (.binaryOp dst op i j) (write ρ dst n)
  | guard (op : Comparison) (i j yes) :
      (binary op.op (.int (ρ i)) (.int (ρ j)) >>= Value.truth) = .ok yes →
      Executes ρ (.guard op i j yes) ρ
  | join (old back limits) : Executes ρ (.join old back limits) ρ

theorem valid_write {ρ : Env} {i : Nat} {x : Int} (v : Valid ρ) (h : top.contains x) :
    Valid (write ρ i x) := by
  intro j; unfold write; split
  · exact h
  · exact v j

theorem infer_sound {f : Facts} {ρ σ : Env} {e : Event}
    (v : Valid ρ) (m : f.models ρ) (step : Executes ρ e σ) :
    Valid σ ∧ ∃ g, infer f e = some g ∧ g.models σ := by
  cases step with
  | literal dst n h => exact ⟨valid_write v (signed_top h), _, rfl, put_sound m ⟨Int.le_refl _, Int.le_refl _⟩⟩
  | copy dst src => exact ⟨valid_write v (v src), _, rfl, put_sound m (m.1 src)⟩
  | forget dst n h => exact ⟨valid_write v (signed_top h), _, rfl, put_sound m (signed_top h)⟩
  | binaryOp dst op i j n ev h =>
    exact ⟨valid_write v (signed_top h), _, rfl, put_sound m (transfer_sound (m.1 i) (m.1 j) (v j) ev)⟩
  | guard op i j yes test =>
    have g := constrain_sound m (i := i) (j := j) (branch_holds (op := op) test)
    exact ⟨v, _, by simp [infer, feasible_sound g i j], g⟩
  | join old back limits => exact ⟨v, _, rfl, merge_sound v (.inr m) back limits⟩

inductive Trace : Env → List Event → Env → Prop where
  | nil (ρ) : Trace ρ [] ρ
  | cons {ρ σ τ e es} : Executes ρ e σ → Trace σ es τ → Trace ρ (e :: es) τ

def analyze (f : Facts) : List Event → Option Facts
  | [] => some f
  | e :: es => (infer f e).bind fun next => analyze next es

theorem trace_sound {ρ σ : Env} {es : List Event} (trace : Trace ρ es σ)
    (v : Valid ρ) {f : Facts} (m : f.models ρ) : ∃ g, analyze f es = some g ∧ g.models σ := by
  induction trace generalizing f with
  | nil => exact ⟨f, rfl, m⟩
  | cons step _ ih =>
    obtain ⟨ok, g, h, sat⟩ := infer_sound v m step
    simpa only [analyze, h, Option.bind_some] using ih ok sat

-- No assumed per-block invariant or iteration bound. Every concrete trace
-- survives analysis and its result satisfies all three abstract domains.
theorem analyze_sound {ρ σ : Env} {es : List Event} (trace : Trace ρ es σ) (v : Valid ρ) :
    ∃ g, analyze initial es = some g ∧ g.models σ := by
  apply trace_sound trace v
  exact ⟨v, by simp [initial], by simp [initial]⟩

theorem trace_index {ρ σ : Env} {es : List Event} {g : Facts} {past safe : Bool}
    (trace : Trace ρ es σ) (v : Valid ρ) (result : analyze initial es = some g) (i j : Nat)
    (cert : bounds (g.range i) (g.range j)
      ⟨-difference g j i 0 0, difference g i j 0 0⟩ past safe) :
    checkIndex (σ i) (σ j) past = if safe then .ok (σ i).toNat else .error .outOfBounds := by
  obtain ⟨g', eq, m⟩ := analyze_sound trace v
  rw [result] at eq; cases eq
  apply certifiedIndex cert
  refine ⟨m.1 i, m.1 j, ?_⟩
  have ij := difference_sound m i j 0 0
  have ji := difference_sound m j i 0 0
  simp only [Interval.contains]; omega

end Foxguard.FIR.Symbolic
