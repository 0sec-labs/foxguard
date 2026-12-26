import Contracts
import Symbolic

/-! Translation validation for FIR v3. The supplied entry states are proposed
    inductive invariants, not assumptions. Check the initial state and every
    successor, including loop edges, without reproducing worklist scheduling.
    No field of an obligation is used to compute an instruction result. -/
namespace Foxguard.FIR.Validation
open Lean (Json)
open Symbolic

inductive Origin where
  | stack (id : Nat) | heap (site : Nat) | caller (id : Nat)
  deriving BEq

inductive Val where
  | num (x : Number)
  | ptr (base : Origin) (offset extent : Number) (nullable : Bool)
  | null | opaqueValue

structure State where
  inputs : Std.TreeMap Nat Interval := {}
  diffs : Std.HashMap (Nat × Nat) Int := {}
  exclusions : Std.HashSet (Nat × Int) := {}
  slots : Std.TreeMap Nat Val := {}

def State.input (s : State) (p : Nat) := s.inputs.getD p top

def State.slot (s : State) (i : Nat) := s.slots.getD i .opaqueValue

def Val.number : Val → Number
  | .num n => n
  | _ => .unknown

def State.range (s : State) : Number → Interval
  | .const x => ⟨x,x⟩
  | .span l u => ⟨l,u⟩
  | .unknown => top
  | .affine p a b =>
    let r := s.input p
    pair (a*r.lo+b) (a*r.hi+b)

def subset (a b : Interval) : Bool := decide (b.lo ≤ a.lo ∧ a.hi ≤ b.hi)

def fromRange (r : Interval) : Number := if r.lo == r.hi then .const r.lo else .span r.lo r.hi

def affine (p : Nat) (a b : Int) : Number := if a == 0 then .const b else .affine p a b

def scale (s : State) (x : Number) (k : Int) : Number :=
  match x with
  | .const n => .const (n*k)
  | .affine p a b => affine p (a*k) (b*k)
  | _ => fromRange (transfer .mul (s.range x) ⟨k,k⟩)

def add (s : State) (x y : Number) : Number :=
  match x, y with
  | .const a, .const b => .const (a+b)
  | .const c, .affine p a b | .affine p a b, .const c => .affine p a (b+c)
  | .affine p a b, .affine q c d =>
    if p == q then affine p (a+c) (b+d)
    else fromRange (transfer .add (s.range x) (s.range y))
  | _, _ => fromRange (transfer .add (s.range x) (s.range y))

def compute (s : State) (op : Binary) (x y : Number) : Number :=
  let fallback := fun _ : Unit => fromRange (transfer op (s.range x) (s.range y))
  match op, x, y with
  | .add, _, _ => add s x y
  | .sub, _, _ => add s x (scale s y (-1))
  | .mul, .const k, v | .mul, v, .const k => scale s v k
  | .div, .affine p a b, .const k =>
    if 0 < k ∧ a % k = 0 ∧ b % k = 0 then affine p (a/k) (b/k) else fallback ()
  | _, _, _ => fallback ()

def State.diff (s : State) (x y : Number) : Int :=
  let independent := (s.range x).hi - (s.range y).lo
  match x, y with
  | .affine p 1 a, .affine q 1 b =>
    if p == q then a-b else min independent (s.diffs.getD (p,q) ((s.input p).hi - (s.input q).lo) + a-b)
  | _, _ => independent

def require (ok : Bool) (message : String) : Decode Unit :=
  if ok then .ok () else .error message

def item (a : Array α) (i : Nat) : Decode α :=
  match a[i]? with
  | some v => .ok v
  | none => .error s!"invalid reference {i}"

def row (j : Json) (size : Nat) : Decode (Array Json) := do
  let xs ← j.getArr?
  require (xs.size == size) "malformed fact"
  return xs

def atNat (xs : Array Json) (i : Nat) : Decode Nat := do (← item xs i).getNat?
def atInt (xs : Array Json) (i : Nat) : Decode Int := do (← item xs i).getInt?

def decodeNumber (s : State) (j : Json) : Decode Number := do
  match ← field (α := String) j "kind" with
  | "constant" => return .const (← field j "value")
  | "interval" => return .span (← field j "lower") (← field j "upper")
  | "unknown" => return .unknown
  | "affine" =>
    let p ← field j "parameter"
    let n := Number.affine p (← field j "coefficient") (← field j "bias")
    let input : Interval := ⟨← field j "inputLower", ← field j "inputUpper"⟩
    let output : Interval := ⟨← field j "lower", ← field j "upper"⟩
    require (subset (s.input p) input) "unjustified affine input restriction"
    require (subset (s.range n) output) "unjustified affine output restriction"
    return n
  | _ => throw "unknown number"

def decodeOrigin (j : Json) : Decode Origin := do
  match ← field (α := String) j "kind" with
  | "local" => return .stack (← field j "local")
  | "heap" => return .heap (← field j "site")
  | "caller" => return .caller (← field j "parameter")
  | _ => throw "unsupported pointer origin"

def decodeState (j : Json) : Decode (Option State) := do
  if j == Json.null then return none
  let mut s : State := {}
  for v in (← field (α := Array Json) j "inputs") do
    let xs ← row v 3
    s := { s with inputs := s.inputs.insert (← atNat xs 0) ⟨← atInt xs 1, ← atInt xs 2⟩ }
  for v in (← field (α := Array Json) j "differences") do
    let xs ← row v 3
    s := { s with diffs := s.diffs.insert (← atNat xs 0, ← atNat xs 1) (← atInt xs 2) }
  for v in (← field (α := Array Json) j "excluded") do
    let xs ← row v 2
    s := { s with exclusions := s.exclusions.insert (← atNat xs 0, ← atInt xs 1) }
  for v in (← field (α := Array Json) j "scalars") do
    let xs ← row v 2
    s := { s with slots := s.slots.insert (← atNat xs 0) (.num (← decodeNumber s (← item xs 1))) }
  for v in (← field (α := Array Json) j "pointers") do
    let xs ← row v 5
    let obj ← item xs 1
    let val ← if (← field (α := String) obj "kind") == "null" then pure Val.null else do
      pure (Val.ptr (← decodeOrigin obj) (← decodeNumber s (← item xs 2))
        (← decodeNumber s (← item xs 3)) (← (← item xs 4).getBool?))
    s := { s with slots := s.slots.insert (← atNat xs 0) val }
  return some s

-- An affine equality is stronger than containment of the image. Never
-- replace an unrelated variable by one with the same interval.
def coversNum (s : State) (actual proposed : Number) : Bool :=
  match proposed with
  | .unknown => true
  | .affine .. => actual == proposed
  | _ => subset (s.range actual) (s.range proposed)

def covers (s : State) (actual proposed : Val) : Bool :=
  match actual, proposed with
  | _, .opaqueValue => true
  | .null, .null | .null, .ptr _ _ _ true => true
  | .ptr a i n nullable, .ptr b j m allowed =>
    a == b && (!nullable || allowed) && coversNum s i j && coversNum s n m
  | .num x, .num y => coversNum s x y
  | _, _ => false

def edge (entries : Array (Option State)) (s : State) (dst : Nat) : Decode Unit := do
  let some target ← item entries dst | throw s!"feasible edge to omitted block {dst}"
  for (p,r) in target.inputs do
    require (subset (s.input p) r) s!"block {dst}: unjustified input {p}"
  for ((p,q),k) in target.diffs do
    require (s.diff (.affine p 1 0) (.affine q 1 0) ≤ k) s!"block {dst}: unjustified difference"
  for (p,x) in target.exclusions do
    let r := s.input p
    require (s.exclusions.contains (p,x) || x < r.lo || r.hi < x) s!"block {dst}: unjustified exclusion"
  for (id,wanted) in target.slots do
    require (covers s (s.slot id) wanted) s!"block {dst}: unjustified slot {id}"

def remember (s : State) (x y : Number) (gap : Int) : State :=
  match x, y with
  | .affine p 1 a, .affine q 1 b =>
    let k := b-a-gap
    { s with diffs := s.diffs.insert (p,q) (min k (s.diffs.getD (p,q) k)) }
  | _, _ => s

def excludeValue (s : State) (x : Number) (r : Interval) : State :=
  match x with
  | .affine p 1 b => if r.lo == r.hi then {s with exclusions := s.exclusions.insert (p,r.lo-b)} else s
  | _ => s

def direct (code : Array Action) (i : Nat) : Option Nat :=
  match code[i]? with
  | some (.eval _ (.read (.localSlot id))) => some id
  | _ => none

def narrow (s : State) (x : Number) (slot : Option Nat) (r : Interval) : Option State := do
  if r.lo > r.hi then return ← none
  match x with
  | .affine p k b =>
    if k != 1 && k != -1 then return s
    let bound : Interval := if k == 1 then ⟨r.lo-b, r.hi-b⟩ else ⟨b-r.hi,b-r.lo⟩
    let mut limit := meet (s.input p) bound
    for _ in [:s.exclusions.size] do
      let lo := s.exclusions.contains (p,limit.lo)
      let hi := s.exclusions.contains (p,limit.hi)
      if !lo && !hi then break
      limit := ⟨if lo then limit.lo+1 else limit.lo, if hi then limit.hi-1 else limit.hi⟩
    guard (limit.lo ≤ limit.hi)
    return {s with inputs := s.inputs.insert p limit}
  | _ =>
    if let some id := slot then return {s with slots := s.slots.insert id (.num (fromRange r))}
    return s

def assume (s : State) (op : Comparison) (x y : Number) (i j : Option Nat) : Option State := do
  let xy := s.diff x y
  let yx := s.diff y x
  let mut t := s
  match op with
  | .eq =>
    guard (xy ≥ 0 ∧ yx ≥ 0)
    t := remember (remember s x y 0) y x 0
  | .ne =>
    guard (xy > 0 ∨ yx > 0)
    guard (i.isNone || i != j)
    t := excludeValue (excludeValue s x (s.range y)) y (diseq (s.range x) (s.range y))
  | .lt => guard (yx ≥ 1 && (i.isNone || i != j)); t := remember s x y 1
  | .le => guard (yx ≥ 0); t := remember s x y 0
  | .gt => guard (xy ≥ 1 && (i.isNone || i != j)); t := remember s y x 1
  | .ge => guard (xy ≥ 0); t := remember s y x 0
  let (a,b) := refine op (s.range x) (s.range y)
  narrow (← narrow t x i a) y j b

def comparison : Binary → Option Comparison
  | .lt => some .lt | .le => some .le | .gt => some .gt | .ge => some .ge
  | .eq => some .eq | .ne => some .ne | _ => none

def refinePointer (s : State) (v : Val) (slot : Option Nat) (truth : Bool) : Option State := do
  let set := fun value => match slot with
    | some id => {s with slots := s.slots.insert id value}
    | none => s
  match v with
  | .ptr base i n nullable =>
    guard (truth || nullable)
    return set (if truth then .ptr base i n false else .null)
  | .null => guard (!truth); return s
  | _ => return s

def branch (s : State) (code : Array Action) (vs : Array Val) (cond : Nat) (yes : Bool) : Option State := do
  let value := fun id => vs[id]?.getD .opaqueValue
  if let some (.eval _ (.binary op l r)) := code[cond]? then
    if let some cmp := comparison op then
      match value l, value r with
      | .num a, .num b => return ← assume s (taken cmp yes) a b (direct code l) (direct code r)
      | .null, v => return ← refinePointer s v (direct code r) (yes == (op matches .ne))
      | v, .null => return ← refinePointer s v (direct code l) (yes == (op matches .ne))
      | _, _ => return s
  let (id, truth) := match code[cond]? with
    | some (.eval _ (.unary .not x)) => (x, !yes)
    | _ => (cond, yes)
  match value id with
  | .num x => assume s (taken .ne truth) x (.const 0) (direct code id) none
  | v => refinePointer s v (direct code id) truth

-- Match an obligation at the actual instruction, before trusting any of
-- its intervals. Missing, duplicate, displaced and unsupported goals fail.
def checkTerm (s : State) (n : Number) (j : Json) : Decode Unit := do
  let claimed ← decodeNumber s j
  require (claimed != .unknown && coversNum s n claimed) "operand does not justify claimed term"

def checkBounds (s : State) (v : Val) (past : Bool) (goal : Option Json) : Decode Unit := do
  if let .null := v then require goal.isNone "bound on null"; return
  let some g := goal | throw "missing bound"
  let pred ← g.getObjVal? "predicate"
  require ((← field (α := String) pred "kind") == "inBounds" &&
    (← field (α := Bool) pred "allowOnePast") == past) "wrong bound kind"
  if (← field (α := String) g "status") == "unknown" then return
  let .ptr base i n _ := v | throw "unresolved pointer origin"
  require ((← decodeOrigin (← pred.getObjVal? "object")) == base) "wrong object"
  checkTerm s i (← pred.getObjVal? "offset")
  checkTerm s n (← pred.getObjVal? "length")
  require (s.diff i n ≤ (← field pred "offsetMinusLengthMax") &&
    s.diff n i ≤ (← field pred "lengthMinusOffsetMax")) "unjustified difference bound"

def checkSize (s : State) (bytes : Number) (goal : Option Json) : Decode Unit := do
  let some g := goal | throw "missing allocation claim"
  let pred ← g.getObjVal? "predicate"
  require ((← field (α := String) pred "kind") == "allocationSize" &&
    (← field (α := Nat) pred "minimum") == 4 && (← field (α := Nat) pred "maximum") == 4294967295)
    "wrong allocation domain"
  if (← field (α := String) g "status") != "unknown" then checkTerm s bytes (← pred.getObjVal? "bytes")

def havoc (s : State) : State :=
  {s with slots := s.slots.filter fun _ v => !(v matches .num _)}

def instantiate (s : State) (args : Array Nat) (vs : Array Val) : Number → Number
  | .affine p a b =>
    let v := (args[p]?.bind fun i => vs[i]?).getD .opaqueValue
    add s (scale s v.number a) (.const b)
  | other => other

def shifted (s : State) (v : Val) (d : Number) : Val :=
  match v with
  | .ptr base i n nullable => .ptr base (add s i d) n nullable
  | other => other

-- Reconstruct a returned pointer only when all non-null alternatives
-- agree on its origin. Its postcondition is proved independently in post.
def resultValue (s : State) (vs : Array Val) (args : Array Nat) (site : Nat)
    (c : Contract) : Val := Id.run do
  let num := instantiate s args vs
  let offset := num (c.resultOffset.getD .unknown)
  let mut result := Val.null
  let mut nullable := false
  for src in c.returned do
    let mut candidate := Val.null
    match src with
    | .argument k =>
      candidate := shifted s ((args[k]?.bind (fun v => vs[v]?)).getD .opaqueValue) offset
    | .fresh =>
      let some fresh := c.region | return .opaqueValue
      candidate := .ptr (.heap site) offset (num fresh.len) false
    | .null => nullable := true
    | .nullArgument k =>
      match args[k]?.bind (fun v => vs[v]?) with
      | some (.ptr _ _ _ false) => pure ()
      | _ => nullable := true
    | .invalid => return .opaqueValue
    match candidate with
    | .null => continue
    | .opaqueValue | .num _ => return .opaqueValue
    | .ptr o i n _ =>
      if let .ptr prev j m _ := result then
        if prev != o || i != j || n != m then return .opaqueValue
      result := candidate
  if let .ptr o i n _ := result then return .ptr o i n nullable
  return result

def instruction (cs : Array Contract) (f : Func) (s : State) (vs : Array Val) (a : Action) (site : Nat)
    (goal : Option Json) : Decode (State × Val) := do
  let getV := fun i => vs[i]?.getD Val.opaqueValue
  let num := fun i => (getV i).number
  let put := fun id v => ({s with slots := s.slots.insert id v}, Val.opaqueValue)
  match a with
  | .eval _ (.allocate bytes _) | .eval _ (.reallocate _ bytes) =>
    checkSize s (num bytes) goal
    return (s, .ptr (.heap site) (.const 0) (compute s .div (num bytes) (.const 4)) true)
  | .eval _ (.offset p i sub) =>
    let v := match getV p with
      | .ptr base off len nullable =>
        Val.ptr base (compute s (if sub then .sub else .add) off (num i)) len nullable
      | other => other
    checkBounds s v true goal
    return (s,v)
  | .eval ty (.read (.indirect p)) =>
    checkBounds s (getV p) false goal
    return (s, if ty == .int then .num .unknown else .opaqueValue)
  | .store (.indirect p) _ =>
    checkBounds s (getV p) false goal
    match getV p with
    | .ptr (.stack id) .. => return ({s with slots := s.slots.erase id}, .opaqueValue)
    | .ptr (.heap _) .. | .ptr (.caller _) .. => return (s, .opaqueValue)
    | _ => return (havoc s, .opaqueValue)
  | _ => require goal.isNone "arithmetic claim at unsupported instruction"
  match a with
  | .live id | .dead id => return ({s with slots := s.slots.erase id}, .opaqueValue)
  | .store (.localSlot id) x => return put id (getV x)
  | .eval ty e =>
    match e with
    | .int n => return (s, .num (.const n))
    | .null => return (s, .null)
    | .address id =>
      let len := match ← item f.locals id with | .array n => n | _ => 1
      return (s, .ptr (.stack id) (.const 0) (.const len) false)
    | .read (.localSlot id) =>
      let v := s.slot id
      return (s, if ty == .int then .num v.number else v)
    | .unary .neg x => return (s, .num (scale s (num x) (-1)))
    | .binary op x y => return (s, .num (compute s op (num x) (num y)))
    | .distance l r =>
      if let (.ptr a i _ _, .ptr b j _ _) := (getV l, getV r) then
        if a == b then return (s, .num (compute s .sub i j))
      return (s, .num .unknown)
    | .call fn args =>
      let c ← item cs fn
      let mut next := s
      for id in args, e in c.params do
        if !e.write then continue
        match getV id with
        | .ptr (.stack slot) .. => next := {next with slots := next.slots.erase slot}
        | .opaqueValue => next := havoc next
        | _ => pure ()
      return (next, if ty == .ptr then resultValue s vs args site c else .num .unknown)
    | _ => return (s, if ty == .int then .num .unknown else .opaqueValue)
  | _ => return (s, .opaqueValue)

-- A call may have several bounds at the same PC. Argument source spans
-- distinguish them; the caller's PC alone would conflate different inputs.
abbrev Key := String × Nat × Nat × Nat
abbrev Goals := Std.HashMap Key Json
abbrev MemoryFacts := Std.HashMap Key (List Json)

-- The concrete observation checks the actual cell. Independently check
-- that the reported origin and displacement designate that argument.
def checkProjectedFacts (s : State) (v : Val) (access release : Option Number)
    (facts : List Json) : Decode Unit := do
  for pred in facts do
    let kind : String ← field pred "kind"
    let obj ← pred.getObjVal? "object"
    let origin : String ← field obj "kind"
    if origin == "null" then
      require (kind == "validRelease" && (v matches .null | .ptr _ _ _ true)) "wrong null release"
      continue
    let .ptr base i _ _ := v | throw "unresolved call argument"
    let target ← if origin == "expired" then pure (Origin.stack (← field obj "local")) else decodeOrigin obj
    require (target == base) "wrong projected object"
    if kind == "initialized" || kind == "validRelease" then
      let some d := (if kind == "initialized" then access else release)
        | throw "missing projected effect"
      let offset ← decodeNumber s (← pred.getObjVal? "offset")
      require (coversNum s (add s i d) offset) "wrong projected offset"

def collect (report : Json) : Decode (Goals × MemoryFacts) := do
  let mut goals : Goals := {}
  let mut facts : MemoryFacts := {}
  for g in (← field (α := Array Json) report "obligations") do
    let kind : String ← field (← g.getObjVal? "predicate") "kind"
    if kind == "inBounds" || kind == "allocationSize" then
      let key : Key := (← field g "function", ← field g "block", ← field g "instruction",
        ← field (← g.getObjVal? "span") "startByte")
      require (!goals.contains key) "multiple candidate arithmetic claims at one operand"
      goals := goals.insert key g
    else if (← field (α := String) g "status") != "unknown" &&
        ["initialized","live","validRelease","compatibleArguments","compatibleBorrow"].contains kind then
      let key : Key := (← field g "function", ← field g "block", ← field g "instruction",
        ← field (← g.getObjVal? "span") "startByte")
      facts := facts.insert key ((← g.getObjVal? "predicate") :: facts.getD key [])
  return (goals,facts)

def validate (j : Json) : Decode Unit := do
  let program ← j.getObjVal? "program"
  let p ← decodeProgram program
  let cs ← decodeContracts p j
  let funcs : Array Json ← field program "functions"
  let table : Array Json ← field j "entries"
  require (table.size == p.size) "incomplete invariant table"
  let (bounds,facts) ← collect (← j.getObjVal? "report")
  let mut goals := bounds
  for fid in [:p.size] do
    let f ← item p fid
    let raw ← item funcs fid
    let name : String ← field raw "name"
    let blocks : Array Json ← field raw "blocks"
    let entries ← (← (← item table fid).getArr?).mapM decodeState
    require (entries.size == f.blocks.size) "incomplete block table"
    let mut start : State := {}
    for i in [:f.params] do
      let v := match ← item f.locals i with
        | .int => Val.num (.affine i 1 0)
        | _ => Val.ptr (.caller i) (.const 0) .unknown true
      start := {start with slots := start.slots.insert i v}
    edge entries start 0
    for bid in [:f.blocks.size] do
      let some input ← item entries bid | continue
      let b ← item f.blocks bid
      let code : Array Json ← field (← item blocks bid) "instructions"
      let mut s := input
      let mut vs := #[]
      for pc in [:b.code.size] do
        let action ← item b.code pc
        let span ← (← item code pc).getObjVal? "span"
        let site : Nat ← field span "startByte"
        if let .eval _ (.call fn args) := action then
          let c ← item cs fn
          let subst := instantiate s args vs
          for k in [:args.size], id in args, e in c.params do
            if e.offset.isNone && e.releaseOffset.isNone then continue
            let loc ← (← item code id).getObjVal? "span"
            let key : Key := (name,bid,pc,← field loc "startByte")
            let v ← item vs id
            let access := e.offset.map subst
            let release := e.releaseOffset.map subst
            checkProjectedFacts s v access release (facts.getD key [])
            if c.resizeFrom == some k then
              checkProjectedFacts s v none release (facts.getD (name,bid,pc,site) [])
            if let some d := access then
              let bound := goals.get? key
              if let some g := bound then require ((← g.getObjVal? "span") == loc) "wrong argument span"
              goals := goals.erase key
              checkBounds s (shifted s v d) false bound
        let key : Key := (name,bid,pc,site)
        let goal := goals.get? key
        goals := goals.erase key
        if let some g := goal then require ((← g.getObjVal? "span") == span) "wrong source location"
        let (next,v) ← (instruction cs f s vs action site goal).mapError
          (fun msg => s!"{name} block {bid} instruction {pc}: {msg}")
        s := next
        vs := vs.push v
      match b.edge with
      | .jump dst => edge entries s dst
      | .branch c yes no =>
        if let some t := branch s b.code vs c true then edge entries t yes
        if let some t := branch s b.code vs c false then edge entries t no
      | .ret _ => pure ()
  require goals.isEmpty "orphaned arithmetic claim"

-- Capture parameters by unification with a kernel-checked theorem. Its
-- proposition is erased at execution, but the exact operands and polarity
-- are retained. Never accept a separate, unbound "proved" flag.
inductive Evidence where
  | bound {i n d : Interval} {past safe : Bool} (proof : bounds i n d past safe)
  | size {b limits : Interval} {safe : Bool} (proof : allocation b limits safe)

def rawRange (j : Json) : Decode Interval := do
  match ← field (α := String) j "kind" with
  | "constant" =>
    let n ← field j "value"
    return ⟨n,n⟩
  | "interval" | "affine" => return ⟨← field j "lower", ← field j "upper"⟩
  | _ => throw "missing theorem operand"

def same (a b : Interval) : Bool := a.lo == b.lo && a.hi == b.hi

def bindProofs (report : Json) (proofs : Array (Nat × Evidence)) : Decode Unit := do
  let claims : Array Json ← field report "obligations"
  let mut next := 0
  for id in [:claims.size] do
    let g ← item claims id
    let pred ← g.getObjVal? "predicate"
    let kind : String ← field pred "kind"
    if kind != "inBounds" && kind != "allocationSize" then continue
    let status : String ← field g "status"
    if status == "unknown" then continue
    let (idx, proof) ← item proofs next
    require (idx == id) "wrong theorem index"
    next := next + 1
    match proof with
    | @Evidence.bound i n d past safe _ =>
      require (kind == "inBounds" && status == (if safe then "proven" else "violated") &&
        past == (← field pred "allowOnePast") &&
        same i (← rawRange (← pred.getObjVal? "offset")) &&
        same n (← rawRange (← pred.getObjVal? "length")) &&
        d.lo == -(← field (α := Int) pred "lengthMinusOffsetMax") &&
        d.hi == (← field pred "offsetMinusLengthMax")) "bound does not match theorem"
    | @Evidence.size b limits safe _ =>
      require (kind == "allocationSize" && status == (if safe then "proven" else "violated") &&
        same b (← rawRange (← pred.getObjVal? "bytes")) &&
        limits.lo == (← field pred "minimum") && limits.hi == (← field pred "maximum"))
        "allocation does not match theorem"
  require (next == proofs.size) "unused theorem"

def replay (data : String) (proofs : Array (Nat × Evidence)) : IO Unit := do
  let check : Decode Unit := do
    let j ← Json.parse data
    validate j
    bindProofs (← j.getObjVal? "report") proofs
  match check with
  | .ok _ => pure ()
  | .error message => throw (IO.userError s!"FIR translation rejected: {message}")

end Foxguard.FIR.Validation
