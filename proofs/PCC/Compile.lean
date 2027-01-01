import PCC.Types

/-!
# Verified compiler and session hub

`compile` collects the dependency closure of what was asked for and accepts it only if it is authorized,
consistent and in budget. Because the closure is the *least* candidate, rejecting it means no pack would
do, which is what makes the compiler complete as well as sound.
-/

namespace PCC

/-! ## Compiler -/

/-- Catalog entries not collected yet: the measure that bounds `close`. -/
def Catalog.uncollected (c : Catalog) (acc : List FactId) : Nat :=
  c.facts.countP (·.id ∉ acc)

theorem Catalog.uncollected_lt {c : Catalog} {i : FactId} {f : Fact} {acc : List FactId}
    (hf : c.lookup i = some f) (hi : i ∉ acc) : c.uncollected (i :: acc) < c.uncollected acc := by
  have hmem : f ∈ c.facts := List.mem_of_find?_eq_some hf
  have hid : f.id = i := by simpa using List.find?_some hf
  unfold Catalog.uncollected
  generalize c.facts = fs at hmem
  induction fs with
  | nil => simp at hmem
  | cons g gs ih =>
    have hle : gs.countP (·.id ∉ i :: acc) ≤ gs.countP (·.id ∉ acc) :=
      List.countP_mono_left (by simp)
    rw [List.countP_cons, List.countP_cons]
    grind

/-- Dependency closure: move handles from `todo` to `acc`, queueing the dependencies of each. Fails on the
first handle that does not denote a fact `r` may read. -/
def close (c : Catalog) (r : Request) : (todo acc : List FactId) → Option (List FactId)
  | [], acc => some acc
  | i :: todo, acc =>
    if _hi : i ∈ acc then close c r todo acc
    else
      match _hf : c.lookup i with
      | none => none
      | some f => if r.MayRead f then close c r (f.deps ++ todo) (i :: acc) else none
termination_by todo acc => (c.uncollected acc, todo.length)
decreasing_by
  · exact Prod.Lex.right _ (by simp)
  · exact Prod.Lex.left _ _ (Catalog.uncollected_lt _hf _hi)

/-- Compile a request against a catalog into a canonical pack, or fail if no pack would do. -/
def compile (c : Catalog) (r : Request) : Option Pack :=
  match close c r r.needs [] with
  | none => none
  | some ids =>
    let p : Pack := ⟨normalize ids⟩
    if Consistent c p ∧ Feasible c r p then some p else none

/-- Restrict a vault to what `r` may read, counting (only) the in-scope records it may not read yet. -/
def project (r : Request) (v : Vault) : Catalog where
  facts    := v.records.filter (r.MayRead ·)
  withheld := v.records.countP (r.Withholds ·)

/-- Serve a request from a raw vault. -/
def run (r : Request) (v : Vault) : Outcome :=
  let c := project r v
  { catalog := c, pack := compile c r }

/-- What the requester gets to see of an outcome. -/
def observe (o : Outcome) : Response :=
  let facts := (o.pack.map (·.resolve o.catalog)).getD []
  { granted   := o.pack.isSome
    handles   := facts.map Fact.id
    outputs   := facts.map Fact.text
    byteCount := (facts.map (·.text.utf8ByteSize)).sum
    withheld  := o.catalog.withheld }

/-! ## Session hub -/

/-- Mount a pack: broadcast those of its facts this session has not received yet. -/
def mount (s : SessionState) (p : Pack) : SessionState × Event :=
  let fresh := (normalize p.ids).filter (· ∉ s.mounted)
  if s.enabled ∧ fresh ≠ [] then
    ({ s with mounted := s.mounted ++ fresh }, .broadcast fresh)
  else
    (s, .quiet)

/-- Perform one operation. -/
def step (s : SessionState) : Op → SessionState × Event
  | .mount p => mount s p
  | .disable => ({ s with enabled := false }, .quiet)

/-- Perform a sequence of operations. -/
def execute (s : SessionState) : List Op → Trace
  | [] => { events := [], final := s }
  | op :: ops =>
    let (s', e) := step s op
    let t := execute s' ops
    { t with events := e :: t.events }

/-- The payloads the hub broadcast during a trace, in order. -/
def hubBroadcasts (t : Trace) : List (List FactId) :=
  t.events.filterMap fun
    | .broadcast ids => some ids
    | .quiet => none

/-! ## Canonical form -/

theorem mem_insertSorted {i j : FactId} {xs : List FactId} :
    j ∈ insertSorted i xs ↔ j = i ∨ j ∈ xs := by
  induction xs with
  | nil => simp [insertSorted]
  | cons x xs ih => grind [insertSorted]

theorem insertSorted_sorted {i : FactId} {xs : List FactId} (h : xs.Pairwise (· < ·)) :
    (insertSorted i xs).Pairwise (· < ·) := by
  induction xs with
  | nil => simp [insertSorted]
  | cons x xs ih =>
    have ⟨hx, hxs⟩ := List.pairwise_cons.1 h
    simp only [insertSorted]
    split
    · next hlt =>
      refine List.pairwise_cons.2 ⟨fun j hj => ?_, h⟩
      rcases List.mem_cons.1 hj with rfl | hj
      · exact hlt
      · exact Nat.lt_trans hlt (hx j hj)
    · next hlt =>
      split
      · exact h
      · next hne =>
        refine List.pairwise_cons.2 ⟨fun j hj => ?_, ih hxs⟩
        rcases mem_insertSorted.1 hj with rfl | hj
        · exact Nat.lt_of_le_of_ne (Nat.le_of_not_lt hlt) (Ne.symm hne)
        · exact hx j hj

/-- Normalizing changes neither what is in a list ... -/
theorem mem_normalize {i : FactId} {xs : List FactId} : i ∈ normalize xs ↔ i ∈ xs := by
  induction xs with
  | nil => simp [normalize]
  | cons x xs ih => simp_all [normalize, mem_insertSorted]

/-- ... nor leaves it unsorted or with duplicates. -/
theorem normalize_sorted (xs : List FactId) : (normalize xs).Pairwise (· < ·) := by
  induction xs with
  | nil => simp [normalize]
  | cons x xs ih => exact insertSorted_sorted ih

theorem normalize_eq_self {xs : List FactId} (h : xs.Pairwise (· < ·)) : normalize xs = xs := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    rw [List.pairwise_cons] at h
    show insertSorted x (normalize xs) = x :: xs
    rw [ih h.2]
    cases xs with
    | nil => rfl
    | cons y ys => simp [insertSorted, h.1 y]

/-- Normalizing twice is normalizing once. -/
theorem normalize_idempotent (xs : List FactId) : normalize (normalize xs) = normalize xs :=
  normalize_eq_self (normalize_sorted xs)

theorem normalize_nodup (xs : List FactId) : (normalize xs).Nodup :=
  (normalize_sorted xs).imp Nat.ne_of_lt

/-! ## Correctness of the closure -/

/-- `i` denotes a fact `r` may read. -/
def Readable (c : Catalog) (r : Request) (i : FactId) : Prop :=
  ∃ f ∈ c.lookup i, r.MayRead f

theorem close_sound {c : Catalog} {r : Request} {todo acc out : List FactId}
    (h : close c r todo acc = some out)
    (hread : ∀ i ∈ acc, Readable c r i)
    (hdeps : ∀ i ∈ acc, ∀ f ∈ c.lookup i, ∀ d ∈ f.deps, d ∈ acc ∨ d ∈ todo) :
    (∀ i ∈ acc, i ∈ out) ∧ (∀ i ∈ todo, i ∈ out) ∧ (∀ i ∈ out, Readable c r i) ∧
      (∀ i ∈ out, ∀ f ∈ c.lookup i, ∀ d ∈ f.deps, d ∈ out) := by
  fun_induction close c r todo acc with
  | case1 acc => grind
  | case2 acc i todo hi ih => grind
  | case3 => simp at h
  | case4 acc i todo hi f hf hr ih => grind [Readable]
  | case5 => simp at h

theorem close_least {c : Catalog} {r : Request} {q todo acc : List FactId}
    (hread : ∀ i ∈ q, Readable c r i)
    (hdeps : ∀ i ∈ q, ∀ f ∈ c.lookup i, ∀ d ∈ f.deps, d ∈ q)
    (htodo : ∀ i ∈ todo, i ∈ q) (hacc : ∀ i ∈ acc, i ∈ q) :
    ∃ out, close c r todo acc = some out ∧ ∀ i ∈ out, i ∈ q := by
  fun_induction close c r todo acc with
  | case1 acc => exact ⟨acc, rfl, hacc⟩
  | case2 acc i todo hi ih => grind
  | case3 => grind [Readable]
  | case4 acc i todo hi f hf hr ih => grind
  | case5 => grind [Readable]

theorem closed_iff {c : Catalog} {p : Pack} :
    Closed c p ↔ ∀ i ∈ p.ids, ∀ f ∈ c.lookup i, ∀ d ∈ f.deps, d ∈ p.ids := by
  constructor
  · exact fun h i hi f hf => h f (List.mem_filterMap.2 ⟨i, hi, hf⟩)
  · intro h f hf
    have ⟨i, hi, hf⟩ := List.mem_filterMap.1 hf
    exact h i hi f hf

theorem sum_map_le_of_subset {xs ys : List FactId} (w : FactId → Nat) (hnd : xs.Nodup)
    (hsub : ∀ i ∈ xs, i ∈ ys) : (xs.map w).sum ≤ (ys.map w).sum := by
  induction xs generalizing ys with
  | nil => simp
  | cons x xs ih =>
    have hperm := (List.perm_cons_erase (hsub x (by simp))).map w
    have := ih (ys := ys.erase x) (by grind) (by grind)
    simp [hperm.sum_nat]
    omega

/-! ## Compiler theorems -/

/-- Whatever `compile` returns is safe to deliver, in budget, and covers the request — for *any* catalog,
including one that was never projected and still contains other ventures' facts. -/
theorem compile_sound {c : Catalog} {r : Request} {p : Pack} (h : compile c r = some p) :
    Safe c r p ∧ Feasible c r p ∧ Covers r p := by
  unfold compile at h
  split at h
  · simp at h
  · next ids hids =>
    have ⟨_, hneeds, hread, hdeps⟩ := close_sound hids (by simp) (by simp)
    simp only [Option.ite_none_right_eq_some, Option.some.injEq] at h
    obtain ⟨⟨hcons, hfeas⟩, rfl⟩ := h
    refine ⟨⟨?_, ?_, hcons⟩, hfeas, ?_⟩
    · exact fun i hi => hread i (mem_normalize.1 hi)
    · exact closed_iff.2 (by simpa only [mem_normalize] using hdeps)
    · exact fun i hi => mem_normalize.2 (hneeds i hi)

/-- If any pack would do, `compile` finds one, and it delivers nothing that pack does not. -/
theorem compile_complete {c : Catalog} {r : Request} {q : Pack}
    (hsafe : Safe c r q) (hfeas : Feasible c r q) (hcov : Covers r q) :
    ∃ p, compile c r = some p ∧ ∀ i ∈ p.ids, i ∈ q.ids := by
  obtain ⟨hauth, hclosed, hcons⟩ := hsafe
  obtain ⟨ids, hids, hsub⟩ := close_least hauth (closed_iff.1 hclosed) hcov (acc := []) (by simp)
  have hsub' : ∀ i ∈ normalize ids, i ∈ q.ids := fun i hi => hsub i (mem_normalize.1 hi)
  have hres : ∀ f ∈ (Pack.mk (normalize ids)).resolve c, f ∈ q.resolve c := by
    grind [Pack.resolve]
  refine ⟨⟨normalize ids⟩, ?_, hsub'⟩
  have h1 : Consistent c ⟨normalize ids⟩ := fun f hf g hg => hcons f (hres f hf) g (hres g hg)
  have h2 : Feasible c r ⟨normalize ids⟩ :=
    Nat.le_trans (sum_map_le_of_subset _ (normalize_nodup ids) hsub') hfeas
  simp [compile, hids, h1, h2]

/-- A response reveals nothing about other ventures' records, nor about unpublished ones beyond their
number: vaults differing only in those are indistinguishable. -/
theorem compile_noninterference {r : Request} {v₁ v₂ : Vault} (h : LowEquiv r v₁ v₂) :
    observe (run r v₁) = observe (run r v₂) := by
  have : project r v₁ = project r v₂ := by simp only [project, h.readable, h.pending]
  simp only [run, this]

/-- In particular, no foreign record can be noticed, wherever it sits and whatever id it claims. -/
theorem foreign_record_invisible {r : Request} {f : Fact} (hf : f.venture ≠ r.venture)
    (xs ys : List Fact) : observe (run r ⟨xs ++ f :: ys⟩) = observe (run r ⟨xs ++ ys⟩) :=
  compile_noninterference
    { readable := by simp [Request.MayRead, hf]
      pending := by simp [Request.Withholds, hf] }

/-! ## Hub theorems -/

/-- A disabled hub broadcasts nothing, whatever the session asks of it, and its state does not change. -/
theorem disabled_silent {s : SessionState} (h : s.enabled = false) (ops : List Op) :
    hubBroadcasts (execute s ops) = [] ∧ (execute s ops).final = s := by
  induction ops with
  | nil => simp [execute, hubBroadcasts]
  | cons op ops ih =>
    have : step s op = (s, .quiet) := by
      cases s; cases op <;> simp_all [step, mount]
    simpa [execute, this, hubBroadcasts] using ih

/-- Broadcasts repeat neither one another nor what the session had already received. -/
theorem broadcasts_fresh (s : SessionState) (ops : List Op) :
    (hubBroadcasts (execute s ops)).flatten.Nodup ∧
      ∀ i ∈ (hubBroadcasts (execute s ops)).flatten, i ∉ s.mounted := by
  induction ops generalizing s with
  | nil => simp [execute, hubBroadcasts]
  | cons op ops ih =>
    cases op with
    | disable => simpa [execute, step, hubBroadcasts] using ih { s with enabled := false }
    | mount p =>
      by_cases hc : s.enabled ∧ (normalize p.ids).filter (· ∉ s.mounted) ≠ []
      · have hstep : step s (.mount p) =
            ({ s with mounted := s.mounted ++ (normalize p.ids).filter (· ∉ s.mounted) },
              .broadcast ((normalize p.ids).filter (· ∉ s.mounted))) := by
          simp only [step, mount, ite_eq_left hc]
        have ⟨hnd, hnew⟩ :=
          ih { s with mounted := s.mounted ++ (normalize p.ids).filter (· ∉ s.mounted) }
        have hfresh := (normalize_nodup p.ids).filter (· ∉ s.mounted)
        simp only [execute, hstep, hubBroadcasts, List.filterMap_cons, List.flatten_cons] at hnd hnew ⊢
        grind
      · have hstep : step s (.mount p) = (s, .quiet) := by simp only [step, mount, ite_eq_right hc]
        simpa [execute, hstep, hubBroadcasts] using ih s

/-- Over a whole session, however often and in whatever packs a fact is mounted, the hub delivers it at
most once. -/
theorem mount_at_most_once (s : SessionState) (ops : List Op) (i : FactId) :
    (hubBroadcasts (execute s ops)).flatten.count i ≤ 1 :=
  List.nodup_iff_count.1 (broadcasts_fresh s ops).1 i

/-- And an enabled hub does deliver: after mounting a pack, the session has all of it. -/
theorem mount_delivers {s : SessionState} (h : s.enabled = true) (p : Pack) :
    ∀ i ∈ p.ids, i ∈ (mount s p).1.mounted := by
  intro i hi
  have hfresh (hm : i ∉ s.mounted) : i ∈ (normalize p.ids).filter (· ∉ s.mounted) :=
    List.mem_filter.2 ⟨mem_normalize.2 hi, by simpa using hm⟩
  simp only [mount]
  split
  · by_cases hm : i ∈ s.mounted
    · exact List.mem_append.2 (.inl hm)
    · exact List.mem_append.2 (.inr (hfresh hm))
  · next hc =>
    by_cases hm : i ∈ s.mounted
    · exact hm
    · exact absurd ⟨h, List.ne_nil_of_mem (hfresh hm)⟩ hc

end PCC
