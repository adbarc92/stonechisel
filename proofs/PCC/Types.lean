/-!
# Proof-Carrying Context: core types

A *vault* is a raw multi-tenant store. Serving a *request* projects the vault onto the *catalog* the
requester may draw from, then compiles a *pack*: an authorized, dependency-closed, contradiction-free,
in-budget set of facts covering what was asked for.

The predicates below are the specification `PCC.compile` is proved against in `PCC.Compile`. All of them
are decidable, so a pack from any source can be checked without trusting whoever built it.
-/

namespace PCC

/-- Stable handle of a fact. -/
abbrev FactId := Nat

/-- One record: a claim (`key` is `text`), who owns it, what delivering it costs, what it builds on. -/
structure Fact where
  id        : FactId
  venture   : String
  published : Bool
  key       : String
  text      : String
  cost      : Nat
  deps      : List FactId
  deriving DecidableEq, Repr

/-- Raw multi-tenant store. Nothing is assumed of it: ids may collide, even across ventures. -/
structure Vault where
  records : List Fact

/-- What is asked for, on whose behalf, and the most it may cost. -/
structure Request where
  venture : String
  needs   : List FactId
  budget  : Nat

/-- The facts a compilation may draw from, and how many in-scope records were held back. -/
structure Catalog where
  facts    : List Fact
  withheld : Nat

/-- A context pack: the handles of the facts to deliver. -/
structure Pack where
  ids : List FactId
  deriving DecidableEq, Repr

/-! ## Reading facts -/

/-- `r` may read `f`: same venture, and published. -/
def Request.MayRead (r : Request) (f : Fact) : Prop :=
  f.venture = r.venture ∧ f.published = true

instance (r : Request) (f : Fact) : Decidable (r.MayRead f) :=
  inferInstanceAs (Decidable (_ ∧ _))

/-- `f` is in `r`'s scope but not published yet: `r` may learn that it exists, not what it says. -/
def Request.Withholds (r : Request) (f : Fact) : Prop :=
  f.venture = r.venture ∧ f.published = false

instance (r : Request) (f : Fact) : Decidable (r.Withholds f) :=
  inferInstanceAs (Decidable (_ ∧ _))

/-- The fact a handle denotes in a catalog: the first entry carrying it. -/
def Catalog.lookup (c : Catalog) (i : FactId) : Option Fact :=
  c.facts.find? (·.id = i)

/-- Cost of delivering a handle; a dangling handle costs nothing (and is never `Authorized`). -/
def Catalog.costOf (c : Catalog) (i : FactId) : Nat :=
  ((c.lookup i).map Fact.cost).getD 0

/-- The facts a pack denotes in a catalog. -/
def Pack.resolve (p : Pack) (c : Catalog) : List Fact :=
  p.ids.filterMap c.lookup

/-! ## Specification -/

/-- Every handle in the pack denotes a fact the requester may read. -/
def Authorized (c : Catalog) (r : Request) (p : Pack) : Prop :=
  ∀ i ∈ p.ids, ∃ f ∈ c.lookup i, r.MayRead f

/-- Whatever a packed fact depends on is packed too. -/
def Closed (c : Catalog) (p : Pack) : Prop :=
  ∀ f ∈ p.resolve c, ∀ d ∈ f.deps, d ∈ p.ids

/-- No two packed facts say different things about the same key. -/
def Consistent (c : Catalog) (p : Pack) : Prop :=
  ∀ f ∈ p.resolve c, ∀ g ∈ p.resolve c, f.key = g.key → f.text = g.text

/-- The pack may be delivered to the requester as is. -/
def Safe (c : Catalog) (r : Request) (p : Pack) : Prop :=
  Authorized c r p ∧ Closed c p ∧ Consistent c p

/-- The pack fits the request's budget. -/
def Feasible (c : Catalog) (r : Request) (p : Pack) : Prop :=
  (p.ids.map c.costOf).sum ≤ r.budget

/-- The pack contains everything the request asked for. -/
def Covers (r : Request) (p : Pack) : Prop :=
  ∀ i ∈ r.needs, i ∈ p.ids

instance (c : Catalog) (r : Request) (p : Pack) : Decidable (Authorized c r p) :=
  inferInstanceAs (Decidable (∀ i ∈ p.ids, ∃ f ∈ c.lookup i, r.MayRead f))

instance (c : Catalog) (p : Pack) : Decidable (Closed c p) :=
  inferInstanceAs (Decidable (∀ f ∈ p.resolve c, ∀ d ∈ f.deps, d ∈ p.ids))

instance (c : Catalog) (p : Pack) : Decidable (Consistent c p) :=
  inferInstanceAs (Decidable (∀ f ∈ p.resolve c, ∀ g ∈ p.resolve c, f.key = g.key → f.text = g.text))

instance (c : Catalog) (r : Request) (p : Pack) : Decidable (Safe c r p) :=
  inferInstanceAs (Decidable (_ ∧ _ ∧ _))

instance (c : Catalog) (r : Request) (p : Pack) : Decidable (Feasible c r p) :=
  inferInstanceAs (Decidable (_ ≤ _))

instance (r : Request) (p : Pack) : Decidable (Covers r p) :=
  inferInstanceAs (Decidable (∀ i ∈ r.needs, i ∈ p.ids))

/-- Two vaults look the same to `r`: same readable records in the same order, and equally many records
awaiting publication. Other ventures' records, and what unpublished ones say, are unconstrained. -/
structure LowEquiv (r : Request) (v₁ v₂ : Vault) : Prop where
  readable : v₁.records.filter (r.MayRead ·) = v₂.records.filter (r.MayRead ·)
  pending  : v₁.records.countP (r.Withholds ·) = v₂.records.countP (r.Withholds ·)

/-! ## Canonical form -/

/-- Insert into a strictly increasing list, keeping it strictly increasing. -/
def insertSorted (i : FactId) : List FactId → List FactId
  | [] => [i]
  | x :: xs => if i < x then i :: x :: xs else if i = x then x :: xs else x :: insertSorted i xs

/-- Canonical form of a list of handles: increasing, without duplicates. -/
def normalize (xs : List FactId) : List FactId :=
  xs.foldr insertSorted []

/-! ## Serving and sessions -/

/-- Server-side result of a request: the projected catalog and the pack compiled from it, if any. -/
structure Outcome where
  catalog : Catalog
  pack    : Option Pack

/-- Everything a requester learns from a request. -/
structure Response where
  granted   : Bool
  handles   : List FactId
  outputs   : List String
  byteCount : Nat
  withheld  : Nat
  deriving DecidableEq, Repr

/-- Hub state of one session: the switch, and the facts already delivered. -/
structure SessionState where
  enabled : Bool
  mounted : List FactId := []
  deriving DecidableEq, Repr

/-- What a session can ask of the hub. There is no `enable`: a session cannot switch the hub on. -/
inductive Op where
  | mount (p : Pack)
  | disable

/-- Log entry for one `Op`. -/
inductive Event where
  /-- The hub delivered these facts to the session. -/
  | broadcast (ids : List FactId)
  /-- Nothing left the hub. -/
  | quiet
  deriving DecidableEq, Repr

/-- Record of a session: one event per operation, and the state it ended in. -/
structure Trace where
  events : List Event
  final  : SessionState
  deriving DecidableEq, Repr

end PCC
