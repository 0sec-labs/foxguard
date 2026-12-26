import MemoryProof

namespace Foxguard.FIR.Kernel
open Lean (Json)
open Validation (item require)

-- Resolve source sites once at replay. The proof itself uses block and PC,
-- never the text of a diagnostic or the analyzer's object identity.
abbrev Sites := Std.HashMap (Nat × Nat) (Nat × Nat)

def allocationSites (p : Program) (functions : Array Json) : Decode Sites := do
  let mut sites : Sites := {}
  for fid in [:p.size] do
    let f ← item p fid
    let blocks : Array Json ← field (← item functions fid) "blocks"
    for bid in [:f.blocks.size] do
      let block ← item f.blocks bid
      let code : Array Json ← field (← item blocks bid) "instructions"
      for pc in [:block.code.size] do
        match ← item block.code pc with
        | .eval _ (.allocate ..) | .eval _ (.reallocate ..) | .eval .ptr (.call ..) =>
          let span ← (← item code pc).getObjVal? "span"
          let key := (fid, ← field (α := Nat) span "startByte")
          require (!sites.contains key) "ambiguous allocation site"
          sites := sites.insert key (bid,pc)
        | _ => pure ()
  return sites

def pointerLoad (code : Array Action) (id : Nat) : Decode (Option (Nat × Nat)) := do
  let mut v := id
  for _ in [:code.size] do
    match ← item code v with
    | .eval .ptr (.offset base ..) => v := base
    | .eval .ptr (.read (.localSlot slot)) => return some (v,slot)
    | _ => return none
  throw "cyclic pointer operand"

def holder (code : Array Action) (id : Nat) : Decode (Option Nat) := do
  return (← pointerLoad code id).map Prod.snd

def access : Action → Option (Place × Bool)
  | .eval _ (.read place) => some (place,false)
  | .store place _ => some (place,true)
  | _ => none

def indirect : Action → Option Nat
  | .eval _ (.offset base ..) | .eval _ (.read (.indirect base))
  | .store (.indirect base) _ => some base
  | _ => none

-- Source spans on a projected claim name the argument expression, not
-- the whole call. A realloc wrapper additionally checks the call itself.
def callArgument (c : Validation.Contract) (code : Array Json) (args : Array Nat)
    (span : Json) : Decode Nat := do
  require (args.size == c.params.size) "wrong call arity"
  let mut found := none
  for h : i in [:args.size] do
    if (← (← item code args[i]).getObjVal? "span") == span then
      require found.isNone "ambiguous call argument"
      found := some i
  let some i := found | throw "unmatched call argument"
  return i

def callMarks (c : Validation.Contract) (f : Func) (b : Block) (block src : Json) (args : Array Nat)
    (g pred : Json) (kind : String) (safe : Bool) : Decode (List MemoryCheck) := do
  let code : Array Json ← field block "instructions"
  let span ← g.getObjVal? "span"
  let resize := kind == "validRelease" && span == (← src.getObjVal? "span")
  let k ← if resize then do
      let some k := c.resizeFrom | throw "missing resize contract"
      pure k
    else callArgument c code args span
  let e ← item c.params k
  let v ← item args k
  if kind == "validRelease" then
    require (e.mayFree && resize == (c.resizeFrom == some k)) "wrong release projection"
    let some offset := e.releaseOffset | throw "missing release offset"
    return [.callRelease ⟨args,v,offset⟩]
  if kind == "nonNull" then
    require (e.requiresNonnull && v == (← field pred "pointer") && safe == (← field pred "mayBeNonNull") &&
      safe != (← field pred "mayBeNull")) "wrong call nullability"
    return [.nonNull v]
  let some delta := e.offset | throw "missing access effect"
  let p : Projection := ⟨args,v,delta⟩
  match kind with
  | "live" => return [.liveValue v]
  | "initialized" =>
    require e.read "missing read effect"
    return [.callRead p]
  | "compatibleBorrow" =>
    let via ← holder b.code v
    let other ← field (α := Nat) pred "competing"
    require ((← item f.locals other) == .ptr && via != some other && via == (← field pred "via") &&
      e.write == (← field pred "write")) "incorrect call loan"
    return [.callBorrow p other e.write (← field pred "exclusive")]
  | "compatibleArguments" =>
    require (k == (← field pred "argument")) "wrong argument pair"
    let mut pairs := []
    for j in [:k] do
      let peer ← item c.params j
      if let some offset := peer.offset then
        let q : Projection := ⟨args,← item args j,offset⟩
        pairs := MemoryCheck.callPair p q e.write peer.write :: pairs
    require (!pairs.isEmpty) "no competing argument"
    return pairs
  | _ => throw "invalid call projection"

-- One diagnostic can entail more than one observation. For example the
-- pointer load can fault on an expired alias before the free is reached.
def memoryMarks (cs : Array Validation.Contract) (sites : Sites) (fid bid : Nat) (f : Func) (raw : Json)
    (g pred : Json) (kind : String) (safe : Bool) : Decode (List (Nat × MemoryCheck)) := do
  let b ← item f.blocks bid
  let blocks : Array Json ← field raw "blocks"
  let block ← item blocks bid
  let pos : Option Nat ← field g "instruction"
  let pc := pos.getD b.code.size
  let src ← match pos with
    | none => block.getObjVal? "terminator"
    | some i => do item (← field block "instructions") i
  let a := b.code[pc]?
  if let some (.eval _ (.call fn args)) := a then
    if kind != "outlivesReturn" && kind != "releasedOrTransferred" then
      let checks ← callMarks (← item cs fn) f b block src args g pred kind safe
      let mut marks := checks.map (pc,·)
      -- A stale argument traps at its local load, before the call PC.
      -- The release displacement can depend on later operands, but no
      -- displacement can make an already expired allocation live.
      for check in checks do
        match check with
        | .callRelease proj =>
          if let some (load,slot) ← pointerLoad b.code proj.value then
            marks := (load,.releaseInput slot) :: marks
        | .liveValue v =>
          if let some (load,slot) ← pointerLoad b.code v then
            marks := (load,.liveSlot slot) :: marks
        | _ => pure ()
      return marks
  require ((← src.getObjVal? "span") == (← g.getObjVal? "span")) "wrong memory source location"
  if kind == "releasedOrTransferred" then
    let site ← field (α := Nat) pred "site"
    let some (ob,op) := sites.get? (fid,site) | throw "unknown allocation site"
    match pos, b.edge with
    | none, .ret ret => return [(pc,.cleanup ob op ret)]
    | some _, _ =>
      require (bid == ob && pc == op) "wrong allocation generation"
      return [(pc,.cleanup ob op none)]
    | _, _ => throw "cleanup outside return"
  let some act := a | throw "missing memory instruction"
  match kind with
  | "outlivesReturn" =>
    let .ret (some v) := b.edge | throw "missing pointer return"
    require (f.result == .ptr && v == pc) "wrong return operand"
    return [(b.code.size,.survives v)]
  | "live" =>
    if let .eval .ptr (.read (.localSlot slot)) := act then return [(pc,.liveSlot slot)]
    let some v := indirect act | throw "missing lifetime operand"
    return [(pc,.liveValue v)]
  | "validRelease" =>
    let v ← match act with
      | .eval _ (.free v) | .eval _ (.reallocate v _) => pure v
      | _ => throw "not a release"
    if let .eval .ptr (.read (.localSlot slot)) := ← item b.code v then
      return [(v,.releaseSlot slot),(pc,.release v)]
    return [(pc,.release v)]
  | "nonNull" =>
    let some v := indirect act | throw "missing null check operand"
    require (v == (← field pred "pointer") && safe == (← field pred "mayBeNonNull") &&
      safe != (← field pred "mayBeNull")) "wrong nullability operand or status"
    return [(pc,.nonNull v)]
  | "initialized" =>
    let .eval _ (.read place) := act | throw "not a read"
    return [(pc,.initialized place)]
  | "sameObject" =>
    let .eval _ (.distance l r) := act | throw "not a pointer difference"
    require (l == (← field pred "left") && r == (← field pred "right")) "wrong difference operands"
    return [(pc,.sameObject l r)]
  | "compatibleBorrow" =>
    let some (place,write) := access act | throw "not a memory access"
    let via ← match place with
      | .localSlot _ => pure none
      | .indirect v => holder b.code v
    let other : Nat ← field pred "competing"
    require ((← item f.locals other) == .ptr && via != some other && via == (← field pred "via") &&
      write == (← field pred "write")) "wrong competing loan or access mode"
    return [(pc,.borrow place other write (← field pred "exclusive"))]
  | _ => throw "unknown memory claim"

end Foxguard.FIR.Kernel
