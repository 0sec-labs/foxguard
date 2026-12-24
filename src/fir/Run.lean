import Decode

namespace Foxguard.FIR

def describe : Outcome → String
  | .running _ => "exhausted"
  | .fault e => s!"fault {reprStr e}"
  | .done (.int i) _ => s!"return {i}"
  | .done .null _ => "return null"
  | .done (.ptr obj i) _ => s!"return ptr {obj} {i}"
  | .done .void _ => "return void"

def execute (p : Program) (fuel : Nat) (choices : List Bool) (args : Array Value) : Outcome :=
  match enter p (p.size - 1) args #[] [] choices with
  | .error e => .fault e
  | .ok s => run p fuel s

end Foxguard.FIR

open Foxguard.FIR

def main (args : List String) : IO Unit := do
  let some fuel := (args.headD "10000").toNat? | throw (IO.userError "expected step limit")
  let choices ← ((args.drop 1).headD "").toList.mapM fun c => do
    match c with
    | '0' => pure false
    | '1' => pure true
    | _ => throw (IO.userError "expected allocation outcomes: 0 or 1")
  let values ← (args.drop 2).toArray.mapM fun arg => do
    if arg == "null" then return Value.null
    let some i := arg.toInt? | throw (IO.userError "expected integer or null")
    return Value.int i
  let input ← IO.getStdin
  repeat
    let line ← input.getLine
    if line.isEmpty then break
    match Lean.Json.parse line >>= decodeProgram with
    | .error e => throw (IO.userError e)
    | .ok p => IO.println (describe (execute p fuel choices values))
