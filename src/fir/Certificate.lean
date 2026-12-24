import Std

-- Integer ranges and difference constraints are inputs, not theorems about C.
-- Every certificate includes a witness that the supplied facts are consistent.
namespace Foxguard

structure Interval where
  lo : Int
  hi : Int

def Interval.contains (r : Interval) (x : Int) : Prop := r.lo ≤ x ∧ x ≤ r.hi

-- The affine product alone is not an FIR operation. Both endpoints must
-- be computed with the bias before restricting to the representable domain.
def affineRange (input output : Interval) (a b : Int) : Prop :=
  input.lo ≤ input.hi ∧
  ∀ x, input.contains x → -9223372036854775808 ≤ a*x+b → a*x+b ≤ 9223372036854775807 →
    output.contains (a*x+b)

theorem certifyAffine {input output : Interval} {a b : Int}
    (nonempty : input.lo ≤ input.hi)
    (lower : output.lo ≤ max (-9223372036854775808) (min (a*input.lo+b) (a*input.hi+b)))
    (upper : min 9223372036854775807 (max (a*input.lo+b) (a*input.hi+b)) ≤ output.hi) :
    affineRange input output a b := by
  refine ⟨nonempty, ?_⟩
  intro x hx lo hi
  unfold Interval.contains
  by_cases sign : 0 ≤ a
  · have l := Int.mul_le_mul_of_nonneg_left hx.1 sign
    have u := Int.mul_le_mul_of_nonneg_left hx.2 sign
    omega
  · have l := Int.mul_le_mul_of_nonpos_left (by omega : a ≤ 0) hx.1
    have u := Int.mul_le_mul_of_nonpos_left (by omega : a ≤ 0) hx.2
    omega

def allocation (bytes limits : Interval) (safe : Bool) : Prop :=
  (∃ b, bytes.contains b) ∧
  ∀ b, bytes.contains b → (if safe then limits.contains b else ¬limits.contains b)

theorem certifyAllocation {bytes limits : Interval} {safe : Bool}
    (facts : bytes.lo ≤ bytes.hi)
    (check : if safe then limits.lo ≤ bytes.lo ∧ bytes.hi ≤ limits.hi
             else bytes.hi < limits.lo ∨ limits.hi < bytes.lo) :
    allocation bytes limits safe := by
  constructor
  · exact ⟨bytes.lo, by omega, facts⟩
  · intro b hb
    cases safe <;> simp [Interval.contains] at hb check ⊢ <;> omega

def bounds (idx len delta : Interval) (onePast safe : Bool) : Prop :=
  let possible := fun i n => idx.contains i ∧ len.contains n ∧ delta.contains (i - n)
  let valid := fun i n : Int => 0 ≤ i ∧ (if onePast then i ≤ n else i < n)
  (∃ i n, possible i n) ∧
  ∀ i n, possible i n → (if safe then valid i n else ¬valid i n)

theorem certifyBounds {idx len delta : Interval} {onePast safe : Bool}
    (facts : idx.lo ≤ idx.hi ∧ len.lo ≤ len.hi ∧ delta.lo ≤ delta.hi ∧
             idx.lo - len.hi ≤ delta.hi ∧ delta.lo ≤ idx.hi - len.lo)
    (check : if safe then 0 ≤ idx.lo ∧ (if onePast then delta.hi ≤ 0 else delta.hi < 0)
             else idx.hi < 0 ∨ (if onePast then 0 < delta.lo else 0 ≤ delta.lo)) :
    bounds idx len delta onePast safe := by
  constructor
  · let d := max delta.lo (idx.lo - len.hi)
    let i := max idx.lo (len.lo + d)
    refine ⟨i, i - d, ?_⟩
    simp only [Interval.contains]
    omega
  · intro i n h
    cases safe <;> cases onePast <;> simp [Interval.contains] at h check ⊢ <;> omega

end Foxguard

open Foxguard

