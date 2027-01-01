import PCC.Types
import PCC.Compile
import PCC.Betting

/-!
# `pcc-check`

Command line front end to the verified gates. Exit codes: 0 = admitted (or self-test passed),
1 = rejected (or self-test failed), 2 = malformed command line.
-/

open PCC

def usage : String :=
  "usage: pcc-check self-test
       pcc-check bet --alpha Q --delta Q --lambda Q --wins N --losses N --ties N
       pcc-check harm --alpha Q --rho Q --harms N --total N
where Q is an integer or a fraction such as 1/100, and N is a natural number"

/-! ## Command line -/

/-- Parse `n` or `n/d` exactly. A zero denominator is refused, since Lean would read it as 0. -/
def parseRat? (s : String) : Option QRat :=
  match s.splitOn "/" with
  | [n] => n.toInt?.map fun i => mkRat i 1
  | [n, d] => do
    let n ← n.toInt?
    let d ← d.toNat?
    if d = 0 then none else some (mkRat n d)
  | _ => none

abbrev Options := List (String × String)

def pairUp : List String → Except String Options
  | [] => return []
  | [name] => throw s!"missing value for {name}"
  | name :: value :: rest => return (name, value) :: (← pairUp rest)

/-- Read `--name value` pairs, in any order. Each of `names` must be given exactly once, and nothing else. -/
def parseOptions (names args : List String) : Except String Options := do
  let opts ← pairUp args
  for (name, _) in opts do
    unless names.contains name do throw s!"unknown option {name}"
  for name in names do
    match opts.countP (·.1 == name) with
    | 0 => throw s!"missing option {name}"
    | 1 => pure ()
    | _ => throw s!"option {name} given more than once"
  return opts

def Options.get (opts : Options) (name : String) (parse : String → Option α) : Except String α :=
  match (opts.lookup name).bind parse with
  | some a => return a
  | none => throw s!"bad value for {name}"

def betCommand (args : List String) : Except String Verdict := do
  let o ← parseOptions ["--alpha", "--delta", "--lambda", "--wins", "--losses", "--ties"] args
  return evalGainGate
    (← o.get "--alpha" parseRat?) (← o.get "--delta" parseRat?) (← o.get "--lambda" parseRat?)
    (← o.get "--wins" String.toNat?) (← o.get "--losses" String.toNat?) (← o.get "--ties" String.toNat?)

def harmCommand (args : List String) : Except String Verdict := do
  let o ← parseOptions ["--alpha", "--rho", "--harms", "--total"] args
  return evalHarmGate
    (← o.get "--alpha" parseRat?) (← o.get "--rho" parseRat?)
    (← o.get "--harms" String.toNat?) (← o.get "--total" String.toNat?)

/-! ## Self-test -/

namespace SelfTest

def acmeFacts : List Fact :=
  [ { id := 1, venture := "acme", published := true, key := "db", text := "postgres", cost := 3, deps := [] },
    { id := 2, venture := "acme", published := true, key := "api", text := "v2", cost := 2, deps := [1] },
    { id := 4, venture := "acme", published := true, key := "db", text := "mysql", cost := 1, deps := [] } ]

def draft (text : String) : Fact :=
  { id := 3, venture := "acme", published := false, key := "launch", text, cost := 1, deps := [] }

def foreign : Fact :=
  { id := 5, venture := "zeta", published := true, key := "db", text := "oracle", cost := 1, deps := [] }

def vault : Vault := ⟨foreign :: draft "june" :: acmeFacts⟩

def ask (needs : List FactId) (budget : Nat) : Request := { venture := "acme", needs, budget }

def packFor (needs : List FactId) (budget : Nat) : Option Pack :=
  (run (ask needs budget) vault).pack

def hub (enabled : Bool) (ops : List Op) : List (List FactId) :=
  hubBroadcasts (execute { enabled } ops)

def bet (args : String) : Option Verdict := (betCommand (args.splitOn " ")).toOption
def harm (args : String) : Option Verdict := (harmCommand (args.splitOn " ")).toOption

def checks : List (String × Bool) :=
  [ ("compile: dependencies are included", packFor [2] 5 = some ⟨[1, 2]⟩),
    ("compile: over budget", packFor [2] 4 = none),
    ("compile: contradiction", packFor [2, 4] 100 = none),
    ("compile: unknown handle", packFor [9] 100 = none),
    ("compile: unpublished fact", packFor [3] 100 = none),
    ("compile: foreign fact", packFor [5] 100 = none),
    ("compile: foreign fact in an unprojected catalog",
      compile { facts := vault.records, withheld := 0 } (ask [5] 100) = none),
    ("observe: response contents", observe (run (ask [2] 5) vault) =
      { granted := true, handles := [1, 2], outputs := ["postgres", "v2"], byteCount := 10, withheld := 1 }),
    ("observe: foreign and unpublished contents are invisible",
      observe (run (ask [2] 5) vault) = observe (run (ask [2] 5) ⟨draft "december" :: acmeFacts⟩)),
    ("hub: disabled is silent", hub false [.mount ⟨[1, 2]⟩] = []),
    ("hub: silent once disabled", hub true [.mount ⟨[1]⟩, .disable, .mount ⟨[2]⟩] = [[1]]),
    ("hub: facts are delivered once",
      hub true [.mount ⟨[2, 1, 2]⟩, .mount ⟨[1, 2]⟩, .mount ⟨[2, 3]⟩] = [[1, 2], [3]]),
    ("bet: winning run",
      bet "--alpha 1/100 --delta 2/100 --lambda 1/4 --wins 40 --losses 10 --ties 150" = some .admit),
    ("bet: null run",
      bet "--alpha 1/100 --delta 2/100 --lambda 1/4 --wins 10 --losses 10 --ties 50" = some .reject),
    ("bet: wealth exactly 1/alpha", bet "--alpha 1/2 --delta 0 --lambda 1 --wins 1 --losses 0 --ties 0" = some .admit),
    ("bet: stake above 1", bet "--alpha 1/2 --delta 0 --lambda 2 --wins 9 --losses 0 --ties 0" = some .reject),
    ("harm: 90 clean runs", harm "--alpha 1/100 --rho 5/100 --harms 0 --total 90" = some .admit),
    ("harm: 89 clean runs", harm "--alpha 1/100 --rho 5/100 --harms 0 --total 89" = some .reject),
    ("harm: one harm", harm "--alpha 1/100 --rho 5/100 --harms 1 --total 90" = some .reject),
    ("harm: more harms than runs", harm "--alpha 1/2 --rho 1/2 --harms 2 --total 1" = some .reject),
    ("harm: rho = 1", harm "--alpha 1/2 --rho 1 --harms 0 --total 9" = some .reject),
    ("harm: alpha = 0", harm "--alpha 0 --rho 1/2 --harms 0 --total 9" = some .reject),
    ("options: zero denominator", harm "--alpha 1/0 --rho 1/2 --harms 0 --total 9" = none),
    ("options: decimal", harm "--alpha 0.5 --rho 1/2 --harms 0 --total 9" = none),
    ("options: missing", harm "--alpha 1/2 --rho 1/2 --harms 0" = none),
    ("options: repeated", harm "--alpha 1/2 --rho 1/2 --harms 1 --harms 0 --total 9" = none) ]

end SelfTest

/-! ## Entry point -/

def selfTest : IO UInt32 := do
  let failed := SelfTest.checks.filter (!·.2)
  for (name, _) in failed do
    IO.eprintln s!"FAIL {name}"
  IO.println s!"self-test: {SelfTest.checks.length - failed.length}/{SelfTest.checks.length} checks passed"
  return if failed.isEmpty then 0 else 1

def report : Except String Verdict → IO UInt32
  | .ok .admit => do IO.println "ADMIT"; return 0
  | .ok .reject => do IO.println "REJECT"; return 1
  | .error e => do IO.eprintln s!"pcc-check: {e}\n{usage}"; return 2

def main : List String → IO UInt32
  | ["self-test"] => selfTest
  | "bet" :: args => report (betCommand args)
  | "harm" :: args => report (harmCommand args)
  | _ => do IO.eprintln usage; return 2
