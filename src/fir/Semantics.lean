import Certificate

/-! Concrete semantics of well-typed FIR v3. Source metadata is erased. An
    instruction or terminator takes one step; calls suspend a frame. A finite
    list of allocation outcomes followed by successes chooses one execution. -/
namespace Foxguard.FIR

inductive Ty where
  | int | ptr | array (length : Nat) | void
  deriving DecidableEq

inductive Place where
  | localSlot (id : Nat) | indirect (id : Nat)

inductive Unary where
  | neg | not | bitNot

inductive Binary where
  | add | sub | mul | div | rem | eq | ne | lt | le | gt | ge | bitAnd | bitOr | bitXor

inductive Expr where
  | int (n : Int) | null | read (place : Place) | address (slot : Nat)
  | unary (op : Unary) (operand : Nat) | binary (op : Binary) (left right : Nat)
  | allocate (bytes : Nat) (zeroed : Bool) | reallocate (pointer bytes : Nat)
  | offset (base index : Nat) (subtract : Bool) | distance (left right : Nat)
  | free (pointer : Nat) | call (fn : Nat) (args : Array Nat)

inductive Action where
  | live (slot : Nat) | dead (slot : Nat) | eval (ty : Ty) (expr : Expr)
  | store (place : Place) (value : Nat) | initArray (slot : Nat) (values : Array Nat)

inductive Edge where
  | jump (target : Nat) | branch (condition yes no : Nat) | ret (value : Option Nat)

structure Block where
  code : Array Action
  edge : Edge

structure Func where
  result : Ty
  params : Nat
  locals : Array Ty
  blocks : Array Block

abbrev Program := Array Func

inductive Fault where
  | malformed | overflow | divideByZero | uninitialized | nullPointer | expired
  | outOfBounds | differentObjects | invalidSize | invalidRelease
  deriving Repr, DecidableEq

abbrev Checked := Except Fault

inductive Value where
  | int (n : Int) | null | ptr (object : Nat) (offset : Int) | void
  deriving Repr, DecidableEq

def Ty.accepts : Ty → Value → Bool
  | .int, .int _ | .ptr, .ptr .. | .ptr, .null | .void, .void => true
  | _, _ => false

def Value.integer : Value → Checked Int
  | .int i => .ok i
  | _ => .error .malformed

def Value.truth : Value → Checked Bool
  | .int i => .ok (i != 0)
  | .null => .ok false
  | .ptr .. => .ok true
  | .void => .error .malformed

def bit (b : Bool) : Value := .int (if b then 1 else 0)

def signed (n : Int) : Checked Value :=
  if -2147483648 ≤ n ∧ n ≤ 2147483647 then .ok (.int n) else .error .overflow

def unary (op : Unary) (v : Value) : Checked Value := do
  match op with
  | .not => return bit (!(← v.truth))
  | .neg => signed (-(← v.integer))
  | .bitNot => signed (-1 - (← v.integer))

def arithmetic (op : Binary) (x y : Int) : Checked Value := do
  let a := BitVec.ofInt 32 x
  let b := BitVec.ofInt 32 y
  match op with
  | .add => signed (x + y)
  | .sub => signed (x - y)
  | .mul => signed (x * y)
  | .div | .rem =>
    if y == 0 then throw .divideByZero
    let q := x.tdiv y
    let _ ← signed q
    match op with
    | .div => return .int q
    | _ => return .int (x - q * y)
  | .lt => return bit (x < y)
  | .le => return bit (x ≤ y)
  | .gt => return bit (x > y)
  | .ge => return bit (x ≥ y)
  | .bitAnd => return .int (a &&& b).toInt
  | .bitOr => return .int (a ||| b).toInt
  | .bitXor => return .int (a ^^^ b).toInt
  | _ => throw .malformed

def binary (op : Binary) (x y : Value) : Checked Value := do
  match op with
  | .eq => return bit (decide (x = y))
  | .ne => return bit (decide (x ≠ y))
  | _ =>
    match x, y with
    | .int i, .int j => arithmetic op i j
    | .ptr a i, .ptr b j =>
      if a != b then throw .differentObjects
      arithmetic op i j
    | .null, _ | _, .null => throw .nullPointer
    | _, _ => throw .malformed

-- Memory never recycles an object ID. None is a tombstone; a new loop
-- iteration or successful realloc cannot revive an old pointer.
structure Region where
  heap : Bool
  element : Ty
  size : Nat
  cell : Nat → Option Value

abbrev Memory := Array (Option Region)

def region (m : Memory) (id : Nat) : Checked Region :=
  match m[id]? with
  | some (some r) => .ok r
  | _ => .error .expired

def liveValue (m : Memory) (v : Value) : Checked Value := do
  if let .ptr id _ := v then let _ ← region m id
  return v

def checkIndex (i n : Int) (onePast : Bool) : Checked Nat :=
  if 0 ≤ i ∧ (if onePast then i ≤ n else i < n) then .ok i.toNat else .error .outOfBounds

def checkBytes (bytes : Int) : Checked Nat :=
  if 4 ≤ bytes ∧ bytes ≤ 4294967295 then .ok (bytes.toNat / 4) else .error .invalidSize

def load (r : Region) (i : Int) : Checked Value := do
  let k ← checkIndex i r.size false
  match r.cell k with
  | none => throw .uninitialized
  | some v => return v

def store (r : Region) (i : Int) (v : Value) : Checked Region := do
  let k ← checkIndex i r.size false
  if !r.element.accepts v then throw .malformed
  return { r with cell := fun j => if j = k then some v else r.cell j }

def base (m : Memory) (p : Value) : Checked (Option (Nat × Region)) := do
  match p with
  | .null => return none
  | .ptr id i =>
    let r ← region m id
    if !r.heap || i != 0 then throw .invalidRelease
    return some (id, r)
  | _ => throw .malformed

def retire (m : Memory) (old : Option (Nat × Region)) : Memory :=
  match old with
  | none => m
  | some (id, _) => m.setIfInBounds id none

-- Allocate lazily: even a very large byte count does not eagerly create cells.
def allocate (m : Memory) (old : Option (Nat × Region)) (size : Nat)
    (zeroed success : Bool) : Memory × Value :=
  if success then
    let init := fun k => match old with
      | some (_, r) => if k < r.size then r.cell k else none
      | none => if zeroed then some (.int 0) else none
    let fresh : Region := ⟨true, .int, size, init⟩
    ((retire m old).push (some fresh), .ptr m.size 0)
  else (m, .null)

-- Ghost state only for actual calls. Arguments are immutable even after
-- reassignment. The incoming memory separates caller storage from fresh
-- IDs and records which cells must survive a resize.
structure Invocation where
  args : Array Value
  incoming : Memory
  writes : List (Nat × Int) := []

structure Frame where
  fn : Nat
  block : Nat := 0
  slots : Array (Option Nat)
  -- The next PC is values.size. Non-evals consume an index but have no value.
  values : Array (Option Value) := #[]
  -- Ghost ledger, not a source of liveness. Keep each successful allocation
  -- (block, PC, object), even after free, to distinguish loss from failure.
  owned : List (Nat × Nat × Nat) := []
  invocation : Option Invocation := none

def Frame.wrote (f : Frame) (id : Nat) (i : Int) : Frame :=
  match f.invocation with
  | none => f
  | some a =>
    if id < a.incoming.size then
      { f with invocation := some { a with writes := (id,i) :: a.writes } }
    else f

def Frame.acquire (f : Frame) (id : Nat) : Frame :=
  { f with owned := (f.block, f.values.size, id) :: f.owned }

def Frame.receive (caller callee : Frame) (v : Value) : Frame :=
  let caller := match caller.invocation, callee.invocation with
    | some a, some child =>
      { caller with invocation := some { a with writes := child.writes ++ a.writes } }
    | _, _ => caller
  match v with
  | .ptr id _ =>
    if callee.owned.any (fun a => a.2.2 == id) then caller.acquire id else caller
  | _ => caller

structure Machine where
  mem : Memory
  frame : Frame
  callers : List (Ty × Frame) := []
  decisions : List Bool := []

inductive Outcome where
  | running (state : Machine) | done (result : Value) (mem : Memory) | fault (why : Fault)

def get (a : Array α) (i : Nat) : Checked α :=
  match a[i]? with
  | some x => .ok x
  | none => .error .malformed

def lookup (a : Array (Option α)) (i : Nat) : Checked α := do
  let some x ← get a i | throw .malformed
  return x

def Machine.value (s : Machine) (i : Nat) : Checked Value := do
  liveValue s.mem (← lookup s.frame.values i)

def Machine.address (s : Machine) (p : Place) : Checked (Nat × Int) := do
  match p with
  | .localSlot id => return (← lookup s.frame.slots id, 0)
  | .indirect id =>
    match ← s.value id with
    | .ptr obj i => return (obj, i)
    | .null => throw .nullPointer
    | _ => throw .malformed

def Machine.advance (s : Machine) (v : Option Value := none) : Outcome :=
  .running { s with frame.values := s.frame.values.push v }

def Machine.finish (s : Machine) (ty : Ty) (v : Value) : Checked Outcome := do
  if !ty.accepts v then throw .malformed
  return s.advance (some v)

def enter (p : Program) (fn : Nat) (args : Array Value) (mem : Memory)
    (callers : List (Ty × Frame)) (decisions : List Bool) : Checked Machine := do
  let f ← get p fn
  if args.size != f.params then throw .malformed
  let mut m := mem
  let mut slots := Array.replicate f.locals.size (none : Option Nat)
  for i in [:args.size] do
    let ty ← get f.locals i
    let v ← get args i
    if !ty.accepts v then throw .malformed
    if let .int n := v then let _ ← signed n
    -- Check against *incoming* memory. A forged pointer must not start
    -- referring to a slot allocated while binding an earlier argument.
    if let .ptr id _ := v then let _ ← region mem id
    slots := slots.setIfInBounds i (some m.size)
    m := m.push (some ⟨false, ty, 1, fun _ => some v⟩)
  let invocation := if callers.isEmpty then none else some { args, incoming := mem : Invocation }
  return ⟨m, { fn, slots, invocation }, callers, decisions⟩

def mallocStep (s : Machine) (ty : Ty) (old : Option (Nat × Region))
    (bytes : Nat) (zeroed : Bool) : Checked Outcome := do
  let size ← checkBytes (← (← s.value bytes).integer)
  let (mem, v) := allocate s.mem old size zeroed (s.decisions.headD true)
  let frame := match v with
    | .ptr id _ => s.frame.acquire id
    | _ => s.frame
  let next := { s with mem, frame, decisions := s.decisions.drop 1 }
  next.finish ty v

def evaluate (p : Program) (s : Machine) (ty : Ty) (e : Expr) : Checked Outcome := do
  match e with
  | .int n => s.finish ty (← signed n)
  | .null => s.finish ty .null
  | .unary op x => s.finish ty (← unary op (← s.value x))
  | .binary op x y => s.finish ty (← binary op (← s.value x) (← s.value y))
  | .address slot => s.finish ty (.ptr (← lookup s.frame.slots slot) 0)
  | .read place =>
    let (id, i) ← s.address place
    let v ← load (← region s.mem id) i
    s.finish ty (← liveValue s.mem v)
  | .offset x y sub =>
    let (id, i) ← s.address (.indirect x)
    let r ← region s.mem id
    let shift ← (← s.value y).integer
    let j := if sub then i - shift else i + shift
    let _ ← checkIndex j r.size true
    s.finish ty (.ptr id j)
  | .distance x y =>
    let (a, i) ← s.address (.indirect x)
    let (b, j) ← s.address (.indirect y)
    if a != b then throw .differentObjects
    s.finish ty (← signed (i - j))
  | .allocate bytes zero => mallocStep s ty none bytes zero
  | .reallocate x bytes => mallocStep s ty (← base s.mem (← s.value x)) bytes false
  | .free x =>
    let old ← base s.mem (← s.value x)
    let next := { s with mem := retire s.mem old }
    next.finish ty .void
  | .call fn args =>
    let vs ← args.mapM s.value
    return .running (← enter p fn vs s.mem ((ty, s.frame) :: s.callers) s.decisions)

def action (p : Program) (f : Func) (s : Machine) (a : Action) : Checked Outcome := do
  let frame := s.frame
  match a with
  | .eval ty e => evaluate p s ty e
  | .live slot =>
    if (← get frame.slots slot).isSome then throw .malformed
    let ty ← get f.locals slot
    let (element, size) := match ty with
      | .array n => (Ty.int, n)
      | _ => (ty, 1)
    let next := { s with mem := s.mem.push (some ⟨false, element, size, fun _ => none⟩),
                          frame.slots := frame.slots.setIfInBounds slot (some s.mem.size) }
    return next.advance
  | .dead slot =>
    let id ← lookup frame.slots slot
    let next := { s with mem := s.mem.setIfInBounds id none,
                          frame.slots := frame.slots.setIfInBounds slot none }
    return next.advance
  | .store place x =>
    let (id, i) ← s.address place
    let r ← store (← region s.mem id) i (← s.value x)
    let next := { s with mem := s.mem.setIfInBounds id (some r), frame := frame.wrote id i }
    return next.advance
  | .initArray slot ids =>
    let id ← lookup frame.slots slot
    let r ← region s.mem id
    let .array n ← get f.locals slot | throw .malformed
    if ids.size > n then throw .outOfBounds
    let vs ← ids.mapM fun x => do (← s.value x).integer
    let init := { r with cell := fun k => some (.int (vs[k]?.getD 0)) }
    let next := { s with mem := s.mem.setIfInBounds id (some init) }
    return next.advance

def jump (s : Machine) (target : Nat) : Outcome :=
  .running { s with frame.block := target, frame.values := #[] }

def terminate (f : Func) (s : Machine) (edge : Edge) : Checked Outcome := do
  match edge with
  | .jump target => return jump s target
  | .branch x yes no => return jump s (if ← (← s.value x).truth then yes else no)
  | .ret x =>
    -- Lowering emits Dead for all locals (including parameters) before return.
    if s.frame.slots.any Option.isSome then throw .malformed
    let v ← match x with
      | some i => s.value i
      | none => pure Value.void
    if !f.result.accepts v then throw .malformed
    match s.callers with
    | [] => return .done v s.mem
    | (ty, frame) :: callers =>
      let next := { s with frame := frame.receive s.frame v, callers }
      next.finish ty v

def dispatch (p : Program) (s : Machine) : Checked Outcome := do
  let f ← get p s.frame.fn
  let b ← get f.blocks s.frame.block
  let pc := s.frame.values.size
  if pc == b.code.size then terminate f s b.edge
  else action p f s (← get b.code pc)

def step (p : Program) (s : Machine) : Outcome :=
  match dispatch p s with
  | .ok o => o
  | .error e => .fault e

-- Reaching a running state is a finite prefix, not evidence of termination.
inductive Reaches (p : Program) : Machine → Outcome → Prop where
  | here (s) : Reaches p s (.running s)
  | last {s o} : step p s = o → Reaches p s o
  | next {s t o} : step p s = .running t → Reaches p t o → Reaches p s o

def run (p : Program) : Nat → Machine → Outcome
  | 0, s => .running s
  | fuel + 1, s => match step p s with
    | .running t => run p fuel t
    | o => o

end Foxguard.FIR
