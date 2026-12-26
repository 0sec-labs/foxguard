import Lean
import Decode

namespace Foxguard.FIR.Validation
open Lean (Json)

inductive Number where
  | const (x : Int)
  | affine (param : Nat) (scale bias : Int)
  | span (lo hi : Int)
  | unknown
  deriving BEq, Lean.ToExpr

structure Effect where
  read : Bool
  write : Bool
  initializes : Bool
  requiresNonnull : Bool
  mayFree : Bool
  consumes : Bool
  offset : Option Number
  releaseOffset : Option Number
  deriving BEq, Lean.ToExpr

inductive ResultOrigin where
  | argument (p : Nat) | nullArgument (p : Nat) | null | fresh | invalid
  deriving BEq, Lean.ToExpr

structure FreshRegion where
  len : Number
  initialized : Int
  writes : List Number
  deriving BEq, Lean.ToExpr

structure Contract where
  params : Array Effect
  returned : List ResultOrigin
  region : Option FreshRegion
  resultOffset : Option Number
  resizeFrom : Option Nat
  deriving BEq, Lean.ToExpr

-- The coefficients refer to original formals. Never use the reported
-- affine image in place of instantiating it with the actual argument.
def summaryNumber (f : Func) (j : Json) : Decode Number := do
  match ← field (α := String) j "kind" with
  | "constant" => return .const (← field j "value")
  | "interval" =>
    let l ← field (α := Int) j "lower"
    let h ← field (α := Int) j "upper"
    if h < l then throw "empty summary interval"
    return .span l h
  | "unknown" => return .unknown
  | "affine" =>
    let i ← field (α := Nat) j "parameter"
    if i >= f.params || f.locals[i]? != some .int then throw "invalid summary parameter"
    return .affine i (← field j "coefficient") (← field j "bias")
  | _ => throw "invalid summary term"

def optionalNumber (f : Func) (j : Json) (key : String) : Decode (Option Number) := do
  let v ← j.getObjVal? key
  if v == .null then return none
  return some (← summaryNumber f v)

def decodeEffect (f : Func) (j : Json) : Decode Effect := do
  let e : Effect := ⟨← field j "read", ← field j "write", ← field j "initializes",
    ← field j "requiresNonnull", ← field j "mayFree", ← field j "consumes",
    ← optionalNumber f j "offset", ← optionalNumber f j "releaseOffset"⟩
  if (e.initializes && !e.write) || (e.consumes && !e.mayFree) ||
      ((e.read || e.write) != e.offset.isSome) || e.mayFree != e.releaseOffset.isSome then
    throw "inconsistent summary effects"
  return e

def decodeResult (f : Func) (j : Json) : Decode ResultOrigin := do
  match ← field (α := String) j "kind" with
  | "argument" | "nullArgument" =>
    let p ← field (α := Nat) j "parameter"
    if p >= f.params || f.locals[p]? != some .ptr then throw "invalid returned parameter"
    return if (← field (α := String) j "kind") == "argument" then .argument p else .nullArgument p
  | "fresh" => return .fresh
  | "null" => return .null
  | "invalidReturn" | "expired" | "retired" => return .invalid
  | _ => throw "invalid summary result"

-- A malformed argument reference must not make an affine projection
-- vacuously true. Validate the typed SSA call edges, even in omitted blocks.
def checkCalls (p : Program) : Decode (Array Nat) := do
  let mut callees : Std.TreeSet Nat := {}
  for f in p do
    for b in f.blocks do
      for h : pc in [:b.code.size] do
        let .eval ty (.call fid args) := b.code[pc] | continue
        let some callee := p[fid]? | throw "missing callee"
        if ty != callee.result || args.size != callee.params then throw "wrong call signature"
        for k in [:args.size], id in args do
          let some (.eval t _) := b.code[id]? | throw "missing call operand"
          if pc ≤ id || callee.locals[k]? != some t then throw "wrong call operand"
        callees := callees.insert fid
  return callees.toArray

def decodeContracts (p : Program) (input : Json) : Decode (Array Contract) := do
  let raw : Array Json ← field input "summaries"
  if raw.size != p.size then throw "incomplete summary table"
  let mut cs := #[]
  for h : i in [:p.size] do
    let f := p[i]
    let some j := raw[i]? | throw "missing summary"
    let params ← decodeArray j "params" (decodeEffect f)
    if params.size != f.params then throw "wrong summary arity"
    for h : k in [:params.size] do
      let e := params[k]
      if f.locals[k]? != some .ptr && (e.read || e.write || e.mayFree || e.requiresNonnull) then
        throw "memory effect on non-pointer parameter"
    let results ← decodeArray j "returned" (decodeResult f)
    let r ← j.getObjVal? "region"
    let fresh ← if r == .null then pure none else do
      let writes ← decodeArray r "writes" (summaryNumber f)
      pure (some (FreshRegion.mk (← summaryNumber f (← r.getObjVal? "len"))
        (← field r "prefix") writes.toList))
    let resize : Option Nat ← field j "resizeFrom"
    if let some k := resize then
      if !(params[k]?.any (·.mayFree)) || fresh.isNone then throw "invalid resize source"
    if results.contains .fresh != fresh.isSome then throw "inconsistent fresh result"
    let offset ← optionalNumber f j "resultOffset"
    if f.result != .ptr && (!results.isEmpty || offset.isSome) then throw "non-pointer result"
    if offset.isNone && results.any (fun v => v matches .fresh | .argument _) then
      throw "missing result offset"
    cs := cs.push (Contract.mk params results.toList fresh offset resize)
  return cs

end Foxguard.FIR.Validation
