import Soundness

/-! Interval transfer for the integer operations of the FIR machine. The
    hypotheses refer to successful concrete evaluations, not mathematical
    arithmetic silently substituted for trapping FIR operations. -/
namespace Foxguard.FIR.Symbolic

def top : Interval := ⟨-2147483648, 2147483647⟩

def hull (a b : Interval) : Interval := ⟨min a.lo b.lo, max a.hi b.hi⟩

def meet (a b : Interval) : Interval := ⟨max a.lo b.lo, min a.hi b.hi⟩

theorem hull_sound {x : Int} {a b : Interval} (h : a.contains x ∨ b.contains x) :
    (hull a b).contains x := by simp only [hull, Interval.contains] at *; omega

theorem meet_iff {x : Int} {a b : Interval} :
    (meet a b).contains x ↔ a.contains x ∧ b.contains x := by
  simp only [meet, Interval.contains]; omega

-- Endpoint computations in Rust use i128. Fall back once, *after* computing
-- the complete expression; top is valid for an FIR result, not a partial sum.
def bounded (r : Interval) : Interval :=
  if -9223372036854775808 ≤ r.lo ∧ r.hi ≤ 9223372036854775807 then r else top

theorem bounded_sound {r : Interval} {x : Int} (h : r.contains x) (ok : top.contains x) :
    (bounded r).contains x := by unfold bounded; split <;> assumption

def pair (x y : Int) : Interval := ⟨min x y, max x y⟩

def corners (f : Int → Int → Int) (a b : Interval) : Interval :=
  hull (pair (f a.lo b.lo) (f a.lo b.hi)) (pair (f a.hi b.lo) (f a.hi b.hi))

private theorem corners_sound {f : Int → Int → Int} {a b : Interval} {x y : Int}
    (left : (pair (f a.lo y) (f a.hi y)).contains (f x y))
    (right : ∀ z, (pair (f z b.lo) (f z b.hi)).contains (f z y)) :
    (corners f a b).contains (f x y) := by
  have l := right a.lo
  have u := right a.hi
  simp only [corners, hull, pair, Interval.contains] at *
  omega

theorem scale_sound {a : Interval} {x : Int} (h : a.contains x) (k : Int) :
    (pair (k * a.lo) (k * a.hi)).contains (k * x) := by
  simp only [pair, Interval.contains]
  by_cases hk : 0 ≤ k
  · have := Int.mul_le_mul_of_nonneg_left h.1 hk
    have := Int.mul_le_mul_of_nonneg_left h.2 hk
    omega
  · have := Int.mul_le_mul_of_nonpos_left (by omega : k ≤ 0) h.1
    have := Int.mul_le_mul_of_nonpos_left (by omega : k ≤ 0) h.2
    omega

theorem mul_sound {a b : Interval} {x y : Int} (hx : a.contains x) (hy : b.contains y) :
    (corners (· * ·) a b).contains (x * y) := by
  apply corners_sound
  · simpa only [Int.mul_comm y] using scale_sound hx y
  · exact scale_sound hy

-- Truncation towards zero is monotone in the numerator for a positive
-- divisor. In the denominator its direction depends on the numerator sign.
private theorem denom_mono {x y z : Int} (hy : 0 < y) (hz : y ≤ z) :
    (0 ≤ x → x.tdiv z ≤ x.tdiv y) ∧ (x ≤ 0 → x.tdiv y ≤ x.tdiv z) := by
  have hd := Nat.div_le_div_left (a := x.natAbs) (b := z.natAbs) (c := y.natAbs)
    (by omega) (by omega)
  have cmp : (x.tdiv z).natAbs ≤ (x.tdiv y).natAbs := by
    rw [Int.natAbs_tdiv, Int.natAbs_tdiv]; exact hd
  constructor
  · intro h
    have := Int.tdiv_nonneg h (by omega : 0 ≤ y)
    have := Int.tdiv_nonneg h (by omega : 0 ≤ z)
    omega
  · intro h
    have l := Int.tdiv_nonneg (by omega : 0 ≤ -x) (by omega : 0 ≤ y)
    have u := Int.tdiv_nonneg (by omega : 0 ≤ -x) (by omega : 0 ≤ z)
    rw [Int.neg_tdiv] at l u
    omega

private theorem denom_pair {l y u : Int} (hl : 0 < l) (lo : l ≤ y) (hi : y ≤ u) (x : Int) :
    (pair (x.tdiv l) (x.tdiv u)).contains (x.tdiv y) := by
  have a := denom_mono (x := x) hl lo
  have b := denom_mono (x := x) (by omega : 0 < y) hi
  simp only [Interval.contains, pair]
  omega

theorem div_sound {a b : Interval} {x y : Int} (hx : a.contains x) (hy : b.contains y)
    (away : 0 < b.lo ∨ b.hi < 0) : (corners Int.tdiv a b).contains (x.tdiv y) := by
  apply corners_sound
  · simp only [pair, Interval.contains]
    rcases away with h | h
    · have pos := Int.lt_of_lt_of_le h hy.1
      have := Int.tdiv_le_tdiv pos hx.1
      have := Int.tdiv_le_tdiv pos hx.2
      omega
    · have neg := Int.lt_of_le_of_lt hy.2 h
      have l := Int.tdiv_le_tdiv (by omega : 0 < -y) hx.1
      have u := Int.tdiv_le_tdiv (by omega : 0 < -y) hx.2
      simp only [Int.tdiv_neg] at l u
      omega
  · intro z
    rcases away with h | h
    · exact denom_pair h hy.1 hy.2 z
    · have neg := denom_pair (by omega : 0 < -b.hi) (by have := hy.2; omega : -b.hi ≤ -y)
        (by have := hy.1; omega : -y ≤ -b.lo) z
      simp only [Int.tdiv_neg, Interval.contains, pair] at neg ⊢
      omega

def remainder (a : Interval) (k : Int) : Interval :=
  let limit := (k.natAbs : Int) - 1
  ⟨max (min a.lo 0) (-limit), min (max a.hi 0) limit⟩

theorem rem_sound {a : Interval} {x k : Int} (hx : a.contains x) (nz : k ≠ 0) :
    (remainder a k).contains (x - x.tdiv k * k) := by
  have e := Int.tdiv_mul_add_tmod x k
  have bound := Nat.mod_lt x.natAbs (by omega : 0 < k.natAbs)
  have small := Nat.mod_le x.natAbs k.natAbs
  rw [← Int.natAbs_tmod] at bound small
  have pos := Int.tmod_nonneg (a := x) k
  have neg := Int.tmod_nonneg (a := -x) k
  rw [Int.neg_tmod] at neg
  simp only [remainder, Interval.contains] at hx ⊢
  omega

theorem mask_sound (x : BitVec 32) {k : Int} (hk : 0 ≤ k) (hi : k ≤ 2147483647) :
    Interval.contains ⟨0, k⟩ (x &&& BitVec.ofInt 32 k).toInt := by
  have cast : (BitVec.ofInt 32 k).toNat = k.toNat := by
    rw [BitVec.toNat_ofInt, Int.emod_eq_of_lt hk (by omega)]
  have le : (x &&& BitVec.ofInt 32 k).toNat ≤ k.toNat := by
    rw [BitVec.toNat_and, cast]
    exact Nat.and_le_right
  rw [BitVec.toInt_eq_toNat_of_lt (by omega)]
  simp only [Interval.contains]
  omega

private theorem bitRange (v : BitVec 32) : top.contains v.toInt := by
  exact ⟨BitVec.le_toInt v, BitVec.toInt_le⟩

private theorem checked {x z : Int} (e : signed x = .ok (.int z)) : z = x ∧ top.contains z := by
  unfold signed at e
  split at e
  · cases e; exact ⟨rfl, by assumption⟩
  · contradiction

def transfer (op : Binary) (a b : Interval) : Interval :=
  match op with
  | .add => bounded ⟨a.lo + b.lo, a.hi + b.hi⟩
  | .sub => bounded ⟨a.lo - b.hi, a.hi - b.lo⟩
  | .mul => bounded (corners (· * ·) a b)
  | .div => if 0 < b.lo ∨ b.hi < 0 then bounded (corners Int.tdiv a b) else top
  | .rem => if b.lo = b.hi ∧ b.lo ≠ 0 then remainder a b.lo else top
  | .bitAnd => if b.lo = b.hi ∧ 0 ≤ b.lo then ⟨0, b.lo⟩ else top
  | _ => top

private theorem bit_sound {b : Bool} {z : Int} (h : bit b = .int z) : top.contains z := by
  cases b <;> cases h <;> simp [top, Interval.contains]

set_option maxHeartbeats 800000 in
theorem transfer_sound {a b : Interval} {x y z : Int} {op : Binary}
    (hx : a.contains x) (hy : b.contains y) (valid : top.contains y)
    (ev : binary op (.int x) (.int y) = .ok (.int z)) : (transfer op a b).contains z := by
  cases op
  case add | sub | mul =>
    obtain ⟨rfl, ok⟩ := checked ev
    apply bounded_sound _ ok
    all_goals first | exact mul_sound hx hy | (simp only [Interval.contains] at hx hy ⊢; omega)
  case div | rem =>
    by_cases zero : y = 0
    · subst y; cases ev
    have q : signed (x.tdiv y) = .ok (.int (x.tdiv y)) := by
      unfold signed
      split
      · rfl
      · rename_i bad
        have err : signed (x.tdiv y) = .error .overflow := ite_eq_right bad
        simp [binary, arithmetic, zero, err, bind, Except.bind] at ev
    simp [binary, arithmetic, zero, q, bind, Except.bind, pure, Except.pure] at ev
    subst z
    simp only [transfer]
    split
    · first
      | exact bounded_sound (div_sound hx hy (by assumption)) (checked q).2
      | have eq : b.lo = y := by unfold Interval.contains at hy; omega
        rw [eq]; exact rem_sound hx zero
    · first
      | exact (checked q).2
      | have h := rem_sound hx zero
        simp only [remainder, top, Interval.contains] at h valid ⊢
        omega
  case bitAnd =>
    change Except.ok (ε := Fault) (Value.int (BitVec.ofInt 32 x &&& BitVec.ofInt 32 y).toInt) = _ at ev
    cases ev
    simp only [transfer]
    split
    · have eq : b.lo = y := by unfold Interval.contains at hy; omega
      rw [eq]; exact mask_sound _ (by omega) valid.2
    · exact bitRange _
  case bitOr =>
    cases ev; exact bitRange (BitVec.ofInt 32 x ||| BitVec.ofInt 32 y)
  case bitXor =>
    cases ev; exact bitRange (BitVec.ofInt 32 x ^^^ BitVec.ofInt 32 y)
  all_goals
    simp only [binary, arithmetic, pure, Except.pure, Except.ok.injEq] at ev
    exact bit_sound ev

end Foxguard.FIR.Symbolic
