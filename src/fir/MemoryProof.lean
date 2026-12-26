import SummaryProof
import Validate

/-! Concrete memory obligations. Evaluate operands at the marked machine
    state, not using a points-to set, release flag, offset or heap summary
    from the analyzer. In particular a stale pointer must be observed before
    the machine's liveValue check can prevent the next instruction. -/
namespace Foxguard.FIR.Kernel

deriving instance Lean.ToExpr, BEq for Place

structure Projection where
  args : Array Nat
  value : Nat
  offset : Validation.Number
  deriving BEq, Lean.ToExpr

-- Caller obligations are about actual arguments before the call. A
-- non-singleton relative effect must satisfy the claim at every offset.
def projected (s : Machine) (p : Projection) (test : Value → Prop) : Prop :=
  match lookup s.frame.values p.value with
  | .ok .null => test .null
  | .ok (.ptr id i) =>
    let arg := fun k : Nat => p.args[k]?.bind (fun v => s.frame.values[v]?.join)
    ∀ d, represents arg p.offset d → test (.ptr id (i+d))
  | _ => False

def projectedAddress (v : Value) : Checked (Nat × Int) :=
  match v with
  | .ptr id i => .ok (id,i)
  | _ => .error .nullPointer

inductive MemoryCheck where
  | nonNull (value : Nat)
  | liveSlot (slot : Nat)
  | liveValue (value : Nat)
  | initialized (place : Place)
  | sameObject (left right : Nat)
  | borrow (place : Place) (other : Nat) (write exclusive : Bool)
  | release (value : Nat)
  | releaseSlot (slot : Nat)
  | survives (value : Nat)
  | cleanup (block pc : Nat) (returned : Option Nat)
  | callRead (p : Projection)
  | callRelease (p : Projection)
  | releaseInput (slot : Nat)
  | callBorrow (p : Projection) (other : Nat) (write exclusive : Bool)
  | callPair (p q : Projection) (write exclusive : Bool)
  deriving BEq, Lean.ToExpr

def rawSlot (s : Machine) (slot : Nat) : Checked Value := do
  let id ← lookup s.frame.slots slot
  load (← region s.mem id) 0

def live (m : Memory) (v : Checked Value) (safe : Bool) : Prop :=
  match v with
  | .ok (.ptr id i) =>
    liveValue m (.ptr id i) = if safe then .ok (.ptr id i) else .error .expired
  | .ok .null | .error _ => True
  | _ => False

def releasable (m : Memory) (v : Checked Value) (safe : Bool) : Prop :=
  match v with
  | .error _ => True
  | .ok x => match base m x with
    | .ok _ => safe = true
    | .error .expired | .error .invalidRelease => safe = false
    | _ => False

def initialized (s : Machine) (address : Checked (Nat × Int)) (safe : Bool) : Prop :=
  match address with
  | .error _ => True
  | .ok (id,i) => match region s.mem id with
    | .error _ => True
    | .ok r => 0 ≤ i → i < r.size → (r.cell i.toNat).isSome = safe

def compatible (a b : Nat × Int) (write exclusive : Bool) : Prop :=
  a ≠ b ∨ (write = false ∧ exclusive = false)

def loan (address : Checked (Nat × Int)) (other : Checked Value) (write exclusive safe : Bool) : Prop :=
  match address, other with
  | .ok a, .ok (.ptr id i) => compatible a (id,i) write exclusive ↔ safe = true
  | .error _, _ | _, .error _ | _, .ok .null => True
  | _, _ => False

-- Check every successful generation at this site, not just the last value
-- held by the variable. A missing object ID is not a tombstone. Transfer
-- requires that the returned pointer designates this very allocation.
def discharged (s : Machine) (id : Nat) (returned : Option Nat) : Bool :=
  match s.mem[id]? with
  | some none => true
  | some (some r) => match returned.bind (fun v => s.frame.values[v]?.join) with
    | some (.ptr obj _) => r.heap && obj == id
    | _ => false
  | none => false

def cleanup (s : Machine) (b pc : Nat) (ret : Option Nat) (safe : Bool) : Prop :=
  ∀ a ∈ s.frame.owned, a.1 = b → a.2.1 = pc → discharged s a.2.2 ret = safe

def memoryHolds (s : Machine) (check : MemoryCheck) (safe : Bool) : Prop :=
  let raw := lookup s.frame.values
  match check with
  | .nonNull v => match raw v with
    | .ok .null => safe = false
    | .ok (.ptr ..) => safe = true
    | _ => False
  | .liveSlot slot => live s.mem (rawSlot s slot) safe
  | .liveValue v => live s.mem (raw v) safe
  | .initialized place => initialized s (s.address place) safe
  | .sameObject l r => match raw l, raw r with
    | .ok (.ptr a _), .ok (.ptr b _) => a = b ↔ safe = true
    | .ok .null, _ | _, .ok .null => safe = false
    | _, _ => False
  | .borrow place other write exclusive => loan (s.address place) (rawSlot s other) write exclusive safe
  | .callRead p => projected s p (fun v => initialized s (projectedAddress v) safe)
  | .callRelease p => projected s p (fun v => releasable s.mem (.ok v) safe)
  | .releaseInput slot => match rawSlot s slot with
    | .ok (.ptr id _) => s.mem[id]? = some none → safe = false
    | _ => True
  | .callBorrow p other w x => projected s p (fun v => loan (projectedAddress v) (rawSlot s other) w x safe)
  | .callPair p q w x => projected s p (fun v => projected s q (fun u =>
      loan (projectedAddress v) (.ok u) w x safe))
  | .release v => releasable s.mem (raw v) safe
  | .releaseSlot slot => releasable s.mem (rawSlot s slot) safe
  | .survives v => match raw v with
    | .ok .null => safe = true
    | .ok (.ptr id _) => match region s.mem id with
      | .ok _ => safe = true
      | .error .expired => safe = false
      | _ => False
    | _ => False
  | .cleanup b pc ret => cleanup s b pc ret safe

-- A successful exclusive check implies disjoint concrete cells, including
-- distinct offsets into one array. Object equality alone is not enough.
theorem exclusive_disjoint {s : Machine} {p : Place} {other : Nat} {w x : Bool}
    {a : Nat × Int} {obj : Nat} {i : Int}
    (h : memoryHolds s (.borrow p other w x) true) (mode : w = true ∨ x = true)
    (access : s.address p = .ok a) (alias : rawSlot s other = .ok (.ptr obj i)) :
    a ≠ (obj,i) := by
  simp [memoryHolds, loan, access, alias, compatible] at h
  exact h.resolve_right (by grind)

theorem no_leak {s : Machine} {b pc id : Nat} {ret : Option Nat} {r : Region}
    (h : memoryHolds s (.cleanup b pc ret) true) (success : (b,pc,id) ∈ s.frame.owned)
    (alive : s.mem[id]? = some (some r)) :
    ∃ v i, ret = some v ∧ s.frame.values[v]? = some (some (.ptr id i)) := by
  have ok := (show cleanup s b pc ret true from h) _ success rfl rfl
  cases ret with
  | none => simp [discharged, alive] at ok
  | some v =>
    simp [discharged, alive] at ok
    cases e : s.frame.values[v]? with
    | none => simp [e] at ok
    | some x => cases x with
      | none => simp [e] at ok
      | some val =>
        cases val <;> simp [e] at ok
        rw [ok.2] at e
        exact ⟨_,_,rfl,e⟩

theorem expired_load (p : Program) {s : Machine} {slot id : Nat} {i : Int}
    (h : memoryHolds s (.liveSlot slot) false)
    (pointer : rawSlot s slot = .ok (.ptr id i)) :
    evaluate p s .ptr (.read (.localSlot slot)) = .error .expired := by
  have bad : liveValue s.mem (.ptr id i) = .error .expired := by
    simpa [memoryHolds, pointer, live] using h
  cases es : lookup s.frame.slots slot with
  | error _ => simp [rawSlot, es, bind, Except.bind] at pointer
  | ok k =>
    cases er : region s.mem k with
    | error _ => simp [rawSlot, es, er, bind, Except.bind] at pointer
    | ok r =>
      have cell : load r 0 = .ok (.ptr id i) := by
        simpa [rawSlot, es, er, bind, Except.bind] using pointer
      simp [evaluate, Machine.address, es, er, cell, bad, bind, Except.bind, pure, Except.pure]

theorem free_expires_aliases (m : Memory) (id : Nat) (r : Region) (i : Int)
    (valid : id < m.size) :
    liveValue (retire m (some (id,r))) (.ptr id i) = .error .expired := by
  simp [liveValue, retire, region, Array.getElem?_setIfInBounds_self_of_lt valid, bind, Except.bind]

theorem free_step_expires (p : Program) {s t : Machine} {v id : Nat} {r : Region}
    (ptr : s.value v = .ok (.ptr id 0)) (cell : s.mem[id]? = some (some r))
    (heap : r.heap = true)
    (step : evaluate p s .void (.free v) = .ok (.running t)) :
    ∀ i, liveValue t.mem (.ptr id i) = .error .expired := by
  have valid : id < s.mem.size := by
    apply Classical.byContradiction; intro bad
    rw [Array.getElem?_eq_none (Nat.le_of_not_gt bad)] at cell; contradiction
  simp [evaluate, ptr, base, region, cell, heap, Machine.finish, Ty.accepts, Machine.advance,
    bind, Except.bind, pure, Except.pure] at step
  subst t
  exact fun i => free_expires_aliases s.mem id r i valid

-- Connect the ghost ledger to actual allocation transitions. Both ordinary
-- allocation and realloc take this step; failure cannot discharge prior debt.
theorem allocation_ledger {s t : Machine} {v : Nat} {bytes : Int} {n : Nat}
    {old : Option (Nat × Region)} {zeroed : Bool}
    (arg : s.value v = .ok (.int bytes)) (size : checkBytes bytes = .ok n)
    (step : mallocStep s .ptr old v zeroed = .ok (.running t)) :
    if s.decisions.headD true then
      t.frame.owned = (s.frame.block,s.frame.values.size,s.mem.size) :: s.frame.owned
    else t.mem = s.mem ∧ t.frame.owned = s.frame.owned := by
  cases choice : s.decisions.headD true <;>
    simp at choice <;>
    simp [mallocStep, arg, Value.integer, size, allocate, choice, Machine.finish,
      Ty.accepts, Machine.advance, bind, Except.bind, pure, Except.pure] at step <;>
    subst t <;> simp [Frame.acquire]

-- No later successful allocation can revive an old, expired alias.
theorem tombstone_preserved {m : Memory} {id : Nat} (dead : m[id]? = some none)
    (old : Option (Nat × Region)) (n : Nat) (zeroed success : Bool) :
    (allocate m old n zeroed success).1[id]? = some none := by
  have valid : id < m.size := by
    apply Classical.byContradiction; intro bad
    rw [Array.getElem?_eq_none (Nat.le_of_not_gt bad)] at dead; contradiction
  cases success
  · exact dead
  cases old with
  | none => simp [allocate, retire, Array.getElem?_push, Nat.ne_of_lt valid, dead]
  | some pair =>
    obtain ⟨obj,r⟩ := pair
    by_cases eq : obj = id
    · subst obj; simp [allocate, retire, Array.getElem?_push, Nat.ne_of_lt valid,
        Array.getElem?_setIfInBounds_self_of_lt valid]
    · simp [allocate, retire, Array.getElem?_push, Nat.ne_of_lt valid,
        Array.getElem?_setIfInBounds_ne eq, dead]

end Foxguard.FIR.Kernel
