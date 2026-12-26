import Contracts

/-! A summary describes an invocation, not a trusted substitute for one.
    Check attempted effects in every active caller context, including before
    a fault. Check must-effects and return provenance only on normal returns. -/
namespace Foxguard.FIR.Kernel
open Validation (Contract Effect Number FreshRegion ResultOrigin)

abbrev Arguments := Nat → Option Value

def represents (arg : Arguments) (n : Number) (x : Int) : Prop :=
  match n with
  | .const c => x = c
  | .span lo hi => lo ≤ x ∧ x ≤ hi
  | .unknown => True
  | .affine p a b => match arg p with
    | some (.int i) => x = a*i+b
    | _ => False

inductive Access where
  | read | write | release

-- Match actual cells, not names: aliases of the same object at different
-- offsets do not authorize each other's accesses.
def permits (a : Invocation) (kind : Access) (id : Nat) (i : Int) (k : Nat) (e : Effect) : Prop :=
  match a.args[k]? with
  | some (.ptr obj base) =>
    obj = id ∧ match kind with
    | .read => e.read = true ∧ represents (fun j => a.args[j]?) (e.offset.getD .unknown) (i-base)
    | .write => e.write = true ∧ represents (fun j => a.args[j]?) (e.offset.getD .unknown) (i-base)
    | .release => e.mayFree = true ∧ represents (fun j => a.args[j]?) (e.releaseOffset.getD .unknown) (i-base)
  | _ => False

def anyParam (test : Nat → Effect → Prop) (k : Nat) : List Effect → Prop
  | [] => False
  | e :: es => test k e ∨ anyParam test (k+1) es

def covered (c : Contract) (a : Invocation) (writes : List (Nat × Int)) (kind : Access)
    (v : Value) : Prop :=
  match v with
  | .ptr id i => id < a.incoming.size →
    (match kind with | .read => (id,i) ∈ writes | _ => False) ∨
    anyParam (permits a kind id i) 0 c.params.toList
  | .null => match kind with
    | .release => True
    | _ => Value.null ∈ a.args.toList →
      anyParam (fun k e => a.args[k]? = some .null ∧ e.requiresNonnull = true) 0 c.params.toList
  | _ => False

-- Effects inside a nested helper must satisfy the enclosing contract as
-- well. Completed child writes are folded into the parent by Frame.receive.
def stackCovers (cs : Array Contract) (kind : Access) (v : Value)
    (prior : List (Nat × Int)) : List Frame → Prop
  | [] => True
  | f :: fs => match f.invocation with
    | none => stackCovers cs kind v prior fs
    | some a => match cs[f.fn]? with
      | none => False
      | some c => covered c a (a.writes ++ prior) kind v ∧ stackCovers cs kind v (a.writes ++ prior) fs

def observed (cs : Array Contract) (s : Machine) (kind : Access) (v : Nat) : Prop :=
  match lookup s.frame.values v with
  | .ok val => stackCovers cs kind val [] (s.frame :: s.callers.map Prod.snd)
  | .error _ => False

def obligations (m : Memory) (a : Invocation) (k : Nat) : List Effect → Prop
  | [] => True
  | e :: es =>
    (match a.args[k]? with
    | some (.ptr id i) =>
      (e.initializes = true → ∃ j, (id,j) ∈ a.writes ∧
        represents (fun x => a.args[x]?) (e.offset.getD .unknown) (j-i)) ∧
      (e.consumes = true → m[id]? = some none)
    | some .null => True
    | _ => e.initializes = false ∧ e.consumes = false) ∧ obligations m a (k+1) es

def regionFacts (a : Invocation) (r : Region) (d : FreshRegion) : Prop :=
  let arg := fun i => a.args[i]?
  r.heap = true ∧ represents arg d.len r.size ∧
  (∀ j, j < r.size → (j : Int) < d.initialized → (r.cell j).isSome = true) ∧
  (∀ w ∈ d.writes, ∀ j, j < r.size → represents arg w j → (r.cell j).isSome = true)

def resultMatches (s : Machine) (c : Contract) (a : Invocation) (v : Value) : ResultOrigin → Prop
  | .invalid => False
  | .null => v = .null
  | .nullArgument k => v = .null ∧ a.args[k]? = some .null
  | .argument k => match a.args[k]?, v with
    | some (.ptr obj base), .ptr id i => obj = id ∧
        represents (fun j => a.args[j]?) (c.resultOffset.getD .unknown) (i-base)
    | _, _ => False
  | .fresh => match v, c.region with
    | .ptr id i, some d => a.incoming.size ≤ id ∧
      s.frame.owned.any (fun item => item.2.2 == id) = true ∧
      represents (fun j => a.args[j]?) (c.resultOffset.getD .unknown) i ∧
      match region s.mem id with
      | .ok r => regionFacts a r d
      | _ => False
    | _, _ => False

-- Resizing may shrink the object, but may not lose any initialization
-- facts in the intersection of the old and new extents.
def preservesCells (old new : Region) : Prop :=
  ∀ j, j < old.size → j < new.size → (old.cell j).isSome = true → (new.cell j).isSome = true

def resizeResult (s : Machine) (c : Contract) (a : Invocation) (v : Value) : Prop :=
  match c.resizeFrom with
  | none => True
  | some k => match a.args[k]? with
    | some .null => True
    | some (.ptr id _) => match region a.incoming id with
      | .ok old => match v, region s.mem id with
        | .null, .ok retained => retained.size = old.size ∧ preservesCells old retained
        | .ptr fresh _, .error .expired => s.mem[id]? = some none ∧
          match region s.mem fresh with
          | .ok r => preservesCells old r
          | _ => False
        | _, _ => False
      | _ => False
    | _ => False

def post (s : Machine) (c : Contract) (a : Invocation) (v : Value) : Prop :=
  obligations s.mem a 0 c.params.toList ∧ resizeResult s c a v ∧
    match v with
    | .null | .ptr .. => ∃ src ∈ c.returned, resultMatches s c a v src
    | _ => True

def summaryHolds (p : Program) (cs : Array Contract) (s : Machine) : Prop :=
  match s.frame.invocation with
  | none => s.callers = []
  | some a =>
    match cs[s.frame.fn]?, p[s.frame.fn]?.bind (fun f => f.blocks[s.frame.block]?) with
    | some c, some b =>
      match b.code[s.frame.values.size]? with
      | some (.eval _ (.offset v ..)) => match lookup s.frame.values v with
        | .ok .null => observed cs s .read v
        | _ => True
      | some (.eval _ (.read (.indirect v))) => observed cs s .read v
      | some (.store (.indirect v) _) => observed cs s .write v
      | some (.eval _ (.free v)) | some (.eval _ (.reallocate v _)) => observed cs s .release v
      | none => match b.edge with
        | .ret r => match r.map s.value |>.getD (.ok .void) with
          | .error _ => True
          | .ok v => post s c a v
        | _ => True
      | _ => True
    | _, _ => False

-- An initialization guarantee needs an actual successful write. It is not
-- enough that the input cell happened to contain a value before the call.
theorem must_write {m : Memory} {a : Invocation} {k id : Nat} {i : Int} {e : Effect} {es : List Effect}
    (facts : obligations m a k (e :: es)) (arg : a.args[k]? = some (.ptr id i))
    (must : e.initializes = true) :
    ∃ j, (id,j) ∈ a.writes ∧ represents (fun x => a.args[x]?) (e.offset.getD .unknown) (j-i) := by
  rw [obligations, arg] at facts
  exact facts.1.1 must

theorem must_release {m : Memory} {a : Invocation} {k id : Nat} {i : Int} {e : Effect} {es : List Effect}
    (facts : obligations m a k (e :: es)) (arg : a.args[k]? = some (.ptr id i))
    (must : e.consumes = true) : m[id]? = some none := by
  rw [obligations, arg] at facts
  exact facts.1.2 must

theorem fresh_transfer {s : Machine} {a : Invocation} {c : Contract} {id : Nat} {i : Int}
    (h : resultMatches s c a (.ptr id i) .fresh) (caller : Frame) :
    (caller.block, caller.values.size, id) ∈ (caller.receive s.frame (.ptr id i)).owned := by
  cases er : c.region with
  | none => simp [resultMatches, er] at h
  | some d =>
    simp only [resultMatches, er] at h
    have owned := h.2.1
    cases h₁ : caller.invocation <;> cases h₂ : s.frame.invocation <;>
      simp [Frame.receive, h₁, h₂, owned, Frame.acquire]

end Foxguard.FIR.Kernel
