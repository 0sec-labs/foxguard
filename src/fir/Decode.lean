import Lean.Data.Json
import Soundness

/-! Executable adapter for compact `foxguard fir` output. This is a decoder
    for typed frontend output, not a validator for arbitrary input programs. -/
namespace Foxguard.FIR
open Lean (Json FromJson)

abbrev Decode := Except String

def field {α : Type} [FromJson α] (j : Json) (key : String) : Decode α :=
  j.getObjValAs? α key

def decodeArray (j : Json) (key : String) (f : Json → Decode α) : Decode (Array α) := do
  let xs : Array Json ← field j key
  xs.mapM f

def decodeType (j : Json) : Decode Ty := do
  match j with
  | .str "int" => return .int
  | .str "intPtr" => return .ptr
  | .str "void" => return .void
  | _ => return .array (← field (← j.getObjVal? "intArray") "length")

def decodePlace (j : Json) : Decode Place := do
  match j.getObjVal? "local" with
  | .ok _ => return .localSlot (← field j "local")
  | .error _ => return .indirect (← field j "indirect")

def decodeUnary : String → Decode Unary
  | "neg" => .ok .neg
  | "not" => .ok .not
  | "bitNot" => .ok .bitNot
  | s => .error s!"unknown unary operator: {s}"

def decodeBinary : String → Decode Binary
  | "add" => .ok .add
  | "sub" => .ok .sub
  | "mul" => .ok .mul
  | "div" => .ok .div
  | "rem" => .ok .rem
  | "eq" => .ok .eq
  | "ne" => .ok .ne
  | "lt" => .ok .lt
  | "le" => .ok .le
  | "gt" => .ok .gt
  | "ge" => .ok .ge
  | "bitAnd" => .ok .bitAnd
  | "bitOr" => .ok .bitOr
  | "bitXor" => .ok .bitXor
  | s => .error s!"unknown binary operator: {s}"

def decodeExpr (j : Json) : Decode Expr := do
  match ← field (α := String) j "kind" with
  | "int" => return .int (← field j "value")
  | "null" => return .null
  | "read" => return .read (← decodePlace (← j.getObjVal? "place"))
  | "address" => return .address (← field j "local")
  | "unary" => return .unary (← decodeUnary (← field j "op")) (← field j "operand")
  | "binary" => return .binary (← decodeBinary (← field j "op")) (← field j "left") (← field j "right")
  | "allocate" => return .allocate (← field j "bytes") (← field j "zeroed")
  | "reallocate" => return .reallocate (← field j "pointer") (← field j "bytes")
  | "offset" => return .offset (← field j "base") (← field j "index") (← field j "subtract")
  | "distance" => return .distance (← field j "left") (← field j "right")
  | "free" => return .free (← field j "pointer")
  | "call" => return .call (← field j "function") (← field j "args")
  | s => throw s!"unknown expression: {s}"

def decodeAction (j : Json) : Decode Action := do
  match ← field (α := String) j "op" with
  | "live" => return .live (← field j "local")
  | "dead" => return .dead (← field j "local")
  | "eval" => return .eval (← decodeType (← j.getObjVal? "ty")) (← decodeExpr (← j.getObjVal? "expr"))
  | "store" => return .store (← decodePlace (← j.getObjVal? "place")) (← field j "value")
  | "initArray" => return .initArray (← field j "local") (← field j "values")
  | s => throw s!"unknown instruction: {s}"

def decodeEdge (j : Json) : Decode Edge := do
  match ← field (α := String) j "kind" with
  | "jump" => return .jump (← field j "target")
  | "branch" => return .branch (← field j "condition") (← field j "yes") (← field j "no")
  | "return" => return .ret (← field j "value")
  | s => throw s!"unknown terminator: {s}"

def decodeBlock (j : Json) : Decode Block := do
  return ⟨← decodeArray j "instructions" decodeAction, ← decodeEdge (← j.getObjVal? "terminator")⟩

def decodeFunc (j : Json) : Decode Func := do
  let locals ← decodeArray j "locals" (fun v => do decodeType (← v.getObjVal? "ty"))
  return ⟨← decodeType (← j.getObjVal? "returnType"), ← field j "parameterCount", locals,
          ← decodeArray j "blocks" decodeBlock⟩

def decodeProgram (j : Json) : Decode Program := do
  if (← field (α := Nat) j "schemaVersion") != 3 then throw "expected FIR schema version 3"
  let p ← decodeArray j "functions" decodeFunc
  if p.isEmpty then throw "no entry function"
  return p

end Foxguard.FIR
