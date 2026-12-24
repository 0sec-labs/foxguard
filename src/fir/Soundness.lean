import Semantics

namespace Foxguard.FIR

-- Finite execution and the unbounded small-step relation agree exactly.
theorem reaches_iff_run (p : Program) (s : Machine) (o : Outcome) :
    Reaches p s o ↔ ∃ fuel, run p fuel s = o := by
  constructor
  · intro h
    induction h with
    | here => exact ⟨0, rfl⟩
    | last h =>
      refine ⟨1, ?_⟩
      rw [run, h]
      split <;> rfl
    | next h _ ih =>
      obtain ⟨fuel, e⟩ := ih
      exact ⟨fuel + 1, by rw [run, h]; exact e⟩
  · rintro ⟨fuel, rfl⟩
    induction fuel generalizing s with
    | zero => exact .here s
    | succ fuel ih =>
      rw [run]
      cases e : step p s with
      | running t => exact .next e (ih t)
      | done _ _ => exact .last e
      | fault _ => exact .last e

-- These are the same bounds and allocation propositions emitted by --lean.
-- Their use requires evidence that the *concrete* operands satisfy the
-- inferred facts. It does not assume a correctness theorem for the analyzer.
theorem certifiedIndex {idx len delta : Interval} {past safe : Bool} {i n : Int}
    (cert : bounds idx len delta past safe)
    (facts : idx.contains i ∧ len.contains n ∧ delta.contains (i - n)) :
    checkIndex i n past = if safe then .ok i.toNat else .error .outOfBounds := by
  have h := cert.2 i n facts
  unfold checkIndex
  cases safe
  · exact ite_eq_right h
  · exact ite_eq_left h

theorem certifiedSize {bytes : Interval} {safe : Bool} {b : Int}
    (cert : allocation bytes ⟨4, 4294967295⟩ safe) (facts : bytes.contains b) :
    checkBytes b = if safe then .ok (b.toNat / 4) else .error .invalidSize := by
  have h := cert.2 b facts
  unfold checkBytes
  cases safe
  · exact ite_eq_right h
  · exact ite_eq_left h

theorem certifiedLoad {idx len delta : Interval} {r : Region} {i : Int} {v : Value}
    (cert : bounds idx len delta false true)
    (facts : idx.contains i ∧ len.contains r.size ∧ delta.contains (i - r.size))
    (initialized : r.cell i.toNat = some v) : load r i = .ok v := by
  unfold load
  rw [certifiedIndex cert facts]
  change (match r.cell i.toNat with | none => Except.error Fault.uninitialized | some x => Except.ok x) = _
  rw [initialized]

theorem rejectedLoad {idx len delta : Interval} {r : Region} {i : Int}
    (cert : bounds idx len delta false false)
    (facts : idx.contains i ∧ len.contains r.size ∧ delta.contains (i - r.size)) :
    load r i = .error .outOfBounds := by
  unfold load
  rw [certifiedIndex cert facts]
  rfl

theorem read_after_write (r : Region) (i : Int) (v : Value)
    (inside : 0 ≤ i ∧ i < r.size) (typed : r.element.accepts v = true) :
    ∃ r', store r i v = .ok r' ∧ load r' i = .ok v := by
  have ok : checkIndex i r.size false = .ok i.toNat := ite_eq_left inside
  refine ⟨{ r with cell := fun j => if j = i.toNat then some v else r.cell j }, ?_, ?_⟩
  · unfold store
    rw [ok]
    simp [typed, bind, Except.bind, pure, Except.pure]
  · unfold load
    simp [ok, bind, Except.bind, pure, Except.pure]

theorem realloc_failure (m : Memory) (id n : Nat) (r : Region) :
    allocate m (some (id, r)) n false false = (m, .null) := rfl

theorem realloc_expires_old (m : Memory) (id n : Nat) (r : Region) (valid : id < m.size) :
    region (allocate m (some (id, r)) n false true).1 id = .error .expired := by
  simp [region, allocate, retire, Array.getElem?_push, valid, Nat.ne_of_lt valid]

theorem realloc_contents (m : Memory) (id n : Nat) (r : Region) :
    let (next, result) := allocate m (some (id, r)) n false true
    result = .ptr m.size 0 ∧ ∃ fresh, region next m.size = .ok fresh ∧ fresh.size = n ∧
      ∀ k, k < n → fresh.cell k = if k < r.size then r.cell k else none := by
  have fresh (v : Region) : region ((m.setIfInBounds id none).push (some v)) m.size = .ok v := by
    unfold region
    rw [Array.getElem?_push]
    simp
  simp [allocate, retire, fresh]

end Foxguard.FIR
