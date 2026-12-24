import Lean
import Validate

/-! Proof-producing final gate. The executable validator may reject a good
    proposal, but its success is not an axiom: an accepted bundle must also
    carry an inductive proof over the concrete small-step machine. -/
namespace Foxguard.FIR.Kernel

inductive Verdict where
  | index (past safe : Bool)
  | bytes (safe : Bool)
  deriving BEq, Lean.ToExpr

abbrev Marks := List (Nat × Nat × Nat × Verdict)

def findMark (f b pc : Nat) : Marks → Option Verdict
  | [] => none
  | (i,j,k,v) :: tail => if f == i && b == j && pc == k then some v else findMark f b pc tail

-- A fault obtaining the operands (e.g. null) precedes the arithmetic check.
-- Never consult the result of the check itself to decide whether it occurs.
def pointer (s : Machine) (v : Nat) : Checked (Int × Int) := do
  let (id,i) ← s.address (.indirect v)
  let r ← region s.mem id
  return (i,r.size)

def operands (s : Machine) (v : Nat) (delta : Option (Nat × Bool)) : Checked (Int × Int) := do
  let (i,n) ← pointer s v
  match delta with
  | none => return (i,n)
  | some (x,sub) =>
    let d ← (← s.value x).integer
    return (if sub then i-d else i+d,n)

def agreesIndex (a : Checked (Int × Int)) (past safe : Bool) : Prop :=
  match a with
  | .error _ => True
  | .ok (i,n) => checkIndex i n past = if safe then .ok i.toNat else .error .outOfBounds

def agreesSize (s : Machine) (id : Nat) (safe : Bool) : Prop :=
  match s.value id >>= Value.integer with
  | .error _ => True
  | .ok n => checkBytes n = if safe then .ok (n.toNat/4) else .error .invalidSize

def agrees (s : Machine) (a : Action) (v : Verdict) : Prop :=
  match a, v with
  | .eval _ (.offset p i sub), .index true safe => agreesIndex (operands s p (some (i,sub))) true safe
  | .eval _ (.read (.indirect p)), .index false safe
  | .store (.indirect p) _, .index false safe => agreesIndex (operands s p none) false safe
  | .eval _ (.allocate n _), .bytes safe
  | .eval _ (.reallocate _ n), .bytes safe => agreesSize s n safe
  | _, _ => False

def holds (p : Program) (ms : Marks) (s : Machine) : Prop :=
  let f := s.frame.fn
  let b := s.frame.block
  let i := s.frame.values.size
  match findMark f b i ms with
  | none => True
  | some v =>
    match p[f]?.bind (fun fn => fn.blocks[b]?.bind fun block => block.code[i]?) with
    | some a => agrees s a v
    | none => False

-- Finite proof trees may stop at a cut only. Each cut needs a separate
-- proof consuming at least one actual step, preventing circular evidence.
inductive Segment (p : Program) (ms : Marks) (cut : Machine → Prop) : Machine → Prop where
  | stop {s} : cut s → Segment p ms cut s
  | tick {s} : holds p ms s →
      (∀ t, dispatch p s = .ok (.running t) → Segment p ms cut t) → Segment p ms cut s

def Advances (p : Program) (ms : Marks) (cut : Machine → Prop) (s : Machine) : Prop :=
  holds p ms s ∧ ∀ t, dispatch p s = .ok (.running t) → Segment p ms cut t

structure Acceptance (p : Program) (ms : Marks) where
  cut : Machine → Prop
  progress : ∀ s, cut s → Advances p ms cut s
  start : ∀ fn args choices s, enter p fn args #[] [] choices = .ok s → Segment p ms cut s

-- All successful closed entries, all schedules and every finite prefix,
-- including a prefix immediately before an instruction that will trap.
theorem validator_sound {p : Program} {ms : Marks} (proof : Acceptance p ms)
    {fn : Nat} {args : Array Value} {choices : List Bool} {s t : Machine}
    (entry : enter p fn args #[] [] choices = .ok s) (reach : Reaches p s (.running t)) :
    holds p ms t := by
  have inv : ∀ u, Segment p ms proof.cut u → Advances p ms proof.cut u := by
    intro u derivation
    cases derivation with
    | stop h => exact proof.progress _ h
    | tick h next => exact ⟨h,next⟩
  apply (inv t (Symbolic.reachable_sound (proof.start _ _ _ _ entry) ?_ reach)).1
  intro u v d e
  apply (inv u d).2 v
  unfold step at e
  cases h : dispatch p u with
  | error _ => rw [h] at e; contradiction
  | ok o => rw [h] at e; cases e; rfl

theorem entry_bounds {p : Program} {fn : Nat} {args : Array Value} {s : Machine} {ds : List Bool}
    (h : enter p fn args #[] [] ds = .ok s) : fn < p.size := by
  apply Classical.byContradiction
  intro bad
  simp [enter, get, Array.getElem?_eq_none (Nat.le_of_not_gt bad), bind, Except.bind] at h

def continues (p : Program) (ms : Marks) (cut : Machine → Prop) : Checked Outcome → Prop
  | .ok (.running s) => Segment p ms cut s
  | _ => True

theorem advance {p : Program} {ms : Marks} {cut : Machine → Prop} {s : Machine}
    (now : holds p ms s) (next : continues p ms cut (dispatch p s)) :
    Advances p ms cut s := by
  refine ⟨now, ?_⟩
  intro t e
  rw [e] at next
  exact next

theorem tick {p : Program} {ms : Marks} {cut : Machine → Prop} {s : Machine}
    (h : Advances p ms cut s) : Segment p ms cut s := .tick h.1 h.2

theorem throw_eq {α : Type} (e : Fault) : (throw e : Checked α) = .error e := rfl
theorem push_list {α : Type} (xs : List α) (x : α) :
    xs.toArray.push x = (xs ++ [x]).toArray := by simp
theorem set_list {α : Type} (xs : List α) (i : Nat) (x : α) :
    xs.toArray.setIfInBounds i x = (xs.set i x).toArray := by
  apply Array.toList_inj.mp
  simp
theorem replicate_list {α : Type} (n : Nat) (x : α) :
    Array.replicate n x = (List.replicate n x).toArray := by simp

-- Reify the very same typed graph and table used at replay. The generated
-- proof may use automation, but only the kernel's type checker can accept it.
deriving instance Lean.ToExpr, BEq for Ty
deriving instance Lean.ToExpr, BEq for Place
deriving instance Lean.ToExpr, BEq for Unary
deriving instance Lean.ToExpr, BEq for Binary
deriving instance Lean.ToExpr, BEq for Expr
deriving instance Lean.ToExpr, BEq for Action
deriving instance Lean.ToExpr, BEq for Edge
deriving instance Lean.ToExpr, BEq for Block
deriving instance Lean.ToExpr, BEq for Func

def subject (data : String) : Decode (Program × Marks) := do
  let j ← Lean.Json.parse data
  let graph ← j.getObjVal? "program"
  let p ← decodeProgram graph
  let functions : Array Lean.Json ← field graph "functions"
  let mut ids : Std.HashMap String Nat := {}
  for i in [:functions.size] do
    let name : String ← field (← Validation.item functions i) "name"
    Validation.require (!ids.contains name) "duplicate function name"
    ids := ids.insert name i
  let report ← j.getObjVal? "report"
  let mut ms : Marks := []
  for g in (← field (α := Array Lean.Json) report "obligations") do
    let status : String ← field g "status"
    if status == "unknown" then continue
    let safe := status == "proven"
    let pred ← g.getObjVal? "predicate"
    let kind : String ← field pred "kind"
    if kind != "inBounds" && kind != "allocationSize" then continue
    let name : String ← field g "function"
    let some f := ids.get? name | throw "unknown function"
    let v ← if kind == "allocationSize" then pure (Verdict.bytes safe) else do
      pure (Verdict.index (← field pred "allowOnePast") safe)
    ms := (f, ← field g "block", ← field g "instruction", v) :: ms
  return (p,ms.reverse)

elab "firSubject% " data:str : term => do
  match subject data.getString with
  | .error msg => throwError "invalid FIR subject: {msg}"
  | .ok pair => return Lean.toExpr (data.getString, pair)

def replayChecked (data : String) (proofs : Array (Nat × Validation.Evidence))
    (p : Program) (ms : Marks) (_proof : Acceptance p ms) : IO Unit := do
  let .ok actual := subject data | throw (IO.userError "invalid proof subject")
  unless actual == (p,ms) do throw (IO.userError "concrete proof subject mismatch")
  Validation.replay data proofs

-- These rewrites expose one transition at a time. They do not change the
-- statement being proved; a tactic failure just leaves an unproved goal.
elab "fir_split" : tactic => Lean.Elab.Tactic.liftMetaTactic fun goal => do
  let some (yes,no) ← Lean.Meta.splitIfTarget? goal | failure
  return [yes.mvarId, no.mvarId]

elab "fir_split_at " h:ident : tactic => do
  let id ← Lean.Elab.Tactic.getFVarId h
  Lean.Elab.Tactic.liftMetaTactic fun goal => do
    let some (yes,no) ← Lean.Meta.splitIfLocalDecl? goal id | failure
    return [yes,no]

-- A cut may forget all array contents. Case-split a read of an arbitrary
-- cell without assuming it is initialized or even has the expected type.
elab "fir_cell" : tactic => Lean.Elab.Tactic.liftMetaTactic fun goal => goal.withContext do
  let some cell := (← goal.getType).find? fun e =>
    e.isApp && !e.hasLooseBVars &&
      (e.getAppFn.isFVar || (e.isAppOf ``GetElem?.getElem? && e.appArg!.isFVar)) | failure
  let option := Lean.mkConst ``Option [0]
  let ty ← Lean.Meta.inferType cell
  -- A pointer in an arbitrary cell also has an arbitrary object ID. Split
  -- the region lookup; even a live pointer cannot finish an integer read.
  unless (← Lean.Meta.isDefEq ty (Lean.mkApp option (Lean.mkConst ``Value))) ||
      (← Lean.Meta.isDefEq ty (Lean.mkApp option (Lean.mkApp option (Lean.mkConst ``Region)))) do
    failure
  let (ids,g) ← goal.generalize #[{expr := cell, xName? := some `cell}]
  let mut result := []
  for branch in ← g.cases ids[0]! do
    if branch.ctorName == some ``Option.some then
      for v in ← branch.mvarId.cases branch.fields[0]!.fvarId! do
        result := v.mvarId :: result
    else result := branch.mvarId :: result
  return result

macro "fir_reduce" : tactic => `(tactic|
  simp [*, holds, findMark, agrees, agreesIndex, agreesSize, pointer, operands,
    dispatch, action, evaluate, mallocStep, terminate, jump, continues,
    Machine.value, Machine.address, Machine.advance, Machine.finish, Ty.accepts,
    Value.integer, Value.truth, checkBytes, checkIndex, liveValue, region, load,
    store, allocate, base, retire, signed, bit, binary, unary, arithmetic, lookup,
    get, throw_eq, push_list, set_list, bind, Except.bind, pure, Except.pure,
    -List.toArray_appendList, -List.toArray_singleton])

macro "fir_enter" : tactic => `(tactic|
  simp [enter, get, Ty.accepts, signed, throw_eq, replicate_list, push_list, set_list,
    -List.toArray_replicate, -List.toArray_appendList, -List.toArray_singleton,
    List.replicate, List.range', bind, Except.bind, pure, Except.pure] at *)

macro "fir_start " h:ident : tactic => `(tactic|
  (fir_enter
   all_goals repeat' first
     | (fir_split_at $h <;> try fir_enter)
     | contradiction
     | cases ($h:ident)))

macro "fir_step" : tactic => `(tactic|
  first
  | contradiction
  | (apply tick; apply advance; · fir_reduce <;> first | omega | (fir_split <;> first | rfl | omega))
  | (apply advance; · fir_reduce <;> first | omega | (fir_split <;> first | rfl | omega))
  | fir_reduce
  | (fir_split <;> try simp only [decide_eq_true_eq, decide_eq_false_iff_not] at * <;> try omega)
  | fir_cell
  | omega)

end Foxguard.FIR.Kernel
