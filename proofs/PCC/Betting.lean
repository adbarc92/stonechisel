/-!
# Exact-rational betting gates

A gate starts with wealth 1 and bets against its null hypothesis, one observation at a time. If the null
holds the bets are fair or worse, so wealth is not expected to grow (`supermartingale_step`); reaching
`1/α` is therefore evidence against it. Both gates compute wealth in closed form from outcome counts, and
are proved to agree with betting on the outcomes one by one (`evalGainGate_iff`, `evalHarmGate_iff`).

Not formalized here: the step from the one-round bound to "the null is wrongly rejected with probability
at most `α`" (Ville's inequality).
-/

namespace PCC

/-- Exact rationals: Lean core's normalized `Int`/`Nat` fractions. No floating point is involved. -/
abbrev QRat := Rat

/-- A bettor staking a fixed fraction of current wealth on every observation. -/
structure Bet where
  fraction : QRat
  nonneg   : 0 ≤ fraction
  le_one   : fraction ≤ 1

/-- Growth of wealth over one observation with payoff `x` per unit staked. -/
def factor (b : Bet) (x : QRat) : QRat :=
  1 + b.fraction * x

/-- Wealth after betting on every payoff in the list, starting from 1. -/
def wealth (b : Bet) : List QRat → QRat
  | [] => 1
  | x :: xs => factor b x * wealth b xs

/-- Weights of a finite distribution, given as `(probability, payoff)` pairs. -/
structure IsDistribution (d : List (QRat × QRat)) : Prop where
  nonneg : ∀ px ∈ d, 0 ≤ px.1
  total  : (d.map Prod.fst).sum = 1

/-- Expectation of `g` under a finite distribution. -/
def expect (d : List (QRat × QRat)) (g : QRat → QRat) : QRat :=
  (d.map fun px => px.1 * g px.2).sum

/-! ## Betting theorems -/

/-- A bettor who cannot lose more than the stake is never in debt after one round ... -/
theorem factor_nonneg (b : Bet) {x : QRat} (hx : -1 ≤ x) : 0 ≤ factor b x := by
  have h₁ : 0 ≤ b.fraction * (x + 1) := Rat.mul_nonneg b.nonneg (by grind)
  have h₂ := b.le_one
  unfold factor
  grind

/-- ... nor after any number of them. -/
theorem wealth_nonneg (b : Bet) {xs : List QRat} (h : ∀ x ∈ xs, -1 ≤ x) : 0 ≤ wealth b xs := by
  induction xs with
  | nil => exact (by decide : (0 : QRat) ≤ 1)
  | cons x xs ih =>
    rw [List.forall_mem_cons] at h
    exact Rat.mul_nonneg (factor_nonneg b h.1) (ih h.2)

theorem expect_next (b : Bet) (e : QRat) (d : List (QRat × QRat)) :
    expect d (fun x => e * factor b x) =
      e * (d.map Prod.fst).sum + e * b.fraction * expect d id := by
  induction d with
  | nil => simp [expect, Rat.add_zero]
  | cons px d ih =>
    simp only [expect, List.map_cons, List.sum_cons, id] at ih ⊢
    rw [ih, factor]
    grind

/-- If the next payoff has nonpositive expectation, wealth is not expected to grow. -/
theorem supermartingale_step (b : Bet) {e : QRat} (he : 0 ≤ e) {d : List (QRat × QRat)}
    (hd : IsDistribution d) (hmean : expect d id ≤ 0) :
    expect d (fun x => e * factor b x) ≤ e := by
  have h : 0 ≤ e * b.fraction * -expect d id :=
    Rat.mul_nonneg (Rat.mul_nonneg he b.nonneg) (by grind)
  rw [expect_next, hd.total]
  grind

/-! ## Gates -/

/-- Decision of a gate. -/
inductive Verdict where
  | admit
  | reject
  deriving DecidableEq, Repr

/-- Result of comparing candidate and baseline on one paired task. -/
inductive Comparison where
  | win
  | loss
  | tie
  deriving DecidableEq, Repr

/-- Payoff of betting that the candidate's mean advantage (win = 1, loss = -1, tie = 0) exceeds `delta`. -/
def gainPayoff (delta : QRat) : Comparison → QRat
  | .win  => (1 - delta) / (1 + delta)
  | .loss => (-1 - delta) / (1 + delta)
  | .tie  => -delta / (1 + delta)

/-- Wealth after the given numbers of wins, losses and ties. -/
def gainWealth (b : Bet) (delta : QRat) (wins losses ties : Nat) : QRat :=
  factor b (gainPayoff delta .win) ^ wins * factor b (gainPayoff delta .loss) ^ losses *
    factor b (gainPayoff delta .tie) ^ ties

/-- Admit iff wealth reaches `1/alpha`. Parameters outside the range the bet is sound for are rejected. -/
def evalGainGate (alpha delta lambda : QRat) (wins losses ties : Nat) : Verdict :=
  if h : (0 < alpha ∧ alpha < 1) ∧ (0 ≤ delta ∧ delta < 1) ∧ 0 ≤ lambda ∧ lambda ≤ 1 then
    if 1 / alpha ≤ gainWealth ⟨lambda, h.2.2.1, h.2.2.2⟩ delta wins losses ties then .admit
    else .reject
  else .reject

/-- The harm gate stakes everything, so a single harm is ruin. -/
def allIn : Bet where
  fraction := 1
  nonneg   := by decide
  le_one   := by decide

/-- Payoff of betting that the harm rate is below `rho`, chosen so that all-in wealth grows by exactly
`(1 - H) / (1 - rho)`, with `H = 1` for a harmful run and `H = 0` otherwise. -/
def harmPayoff (rho : QRat) (harmed : Bool) : QRat :=
  (1 - if harmed then 1 else 0) / (1 - rho) - 1

/-- Wealth after `harms` harmful runs out of `total`. -/
def harmWealth (rho : QRat) (harms total : Nat) : QRat :=
  ((1 - 1) / (1 - rho)) ^ harms * ((1 - 0) / (1 - rho)) ^ (total - harms)

/-- Admit iff wealth reaches `1/alpha`. Out-of-range parameters and impossible counts are rejected. -/
def evalHarmGate (alpha rho : QRat) (harms total : Nat) : Verdict :=
  if (0 < alpha ∧ alpha < 1) ∧ (0 ≤ rho ∧ rho < 1) ∧ harms ≤ total then
    if 1 / alpha ≤ harmWealth rho harms total then .admit else .reject
  else .reject

/-! ## The gates agree with betting on the outcomes one by one -/

theorem wealth_gainPayoff (b : Bet) (delta : QRat) (xs : List Comparison) :
    wealth b (xs.map (gainPayoff delta)) =
      gainWealth b delta (xs.count .win) (xs.count .loss) (xs.count .tie) := by
  induction xs with
  | nil => simp [wealth, gainWealth, Rat.pow_zero, Rat.mul_one]
  | cons x xs ih =>
    rw [List.map_cons, wealth, ih]
    cases x <;> simp [gainWealth, Rat.pow_succ] <;> grind

/-- The gain gate admits a sequence of outcomes iff the parameters are in range and betting `lambda` on
each outcome in turn ends with wealth at least `1/alpha`. -/
theorem evalGainGate_iff {alpha delta lambda : QRat} (xs : List Comparison) :
    evalGainGate alpha delta lambda (xs.count .win) (xs.count .loss) (xs.count .tie) = .admit ↔
      (0 < alpha ∧ alpha < 1) ∧ (0 ≤ delta ∧ delta < 1) ∧
        ∃ (h₀ : 0 ≤ lambda) (h₁ : lambda ≤ 1),
          1 / alpha ≤ wealth ⟨lambda, h₀, h₁⟩ (xs.map (gainPayoff delta)) := by
  unfold evalGainGate
  split
  · next h =>
    simp only [← wealth_gainPayoff]
    constructor
    · intro hv
      split at hv
      · next hw => exact ⟨h.1, h.2.1, h.2.2.1, h.2.2.2, hw⟩
      · cases hv
    · intro ⟨_, _, _, _, hw⟩
      exact ite_eq_left hw
  · next h =>
    constructor
    · intro hv; cases hv
    · intro ⟨ha, hd, h₀, h₁, _⟩
      exact absurd ⟨ha, hd, h₀, h₁⟩ h

theorem factor_harmPayoff (rho : QRat) (harmed : Bool) :
    factor allIn (harmPayoff rho harmed) = (1 - if harmed then 1 else 0) / (1 - rho) := by
  simp only [factor, allIn, harmPayoff]
  grind

theorem wealth_harmPayoff (rho : QRat) (xs : List Bool) :
    wealth allIn (xs.map (harmPayoff rho)) = harmWealth rho (xs.count true) xs.length := by
  induction xs with
  | nil => simp [wealth, harmWealth, Rat.pow_zero, Rat.mul_one]
  | cons harmed xs ih =>
    have hle : xs.count true ≤ xs.length := List.count_le_length
    rw [List.map_cons, wealth, ih, factor_harmPayoff]
    cases harmed with
    | true => simp [harmWealth, Rat.pow_succ]; grind
    | false =>
      have hsub : xs.length + 1 - xs.count true = xs.length - xs.count true + 1 := by omega
      simp [harmWealth, hsub, Rat.pow_succ]
      grind

/-- The harm gate admits a sequence of runs (`true` = harmful) iff the parameters are in range and betting
everything on each run in turn ends with wealth at least `1/alpha`. -/
theorem evalHarmGate_iff {alpha rho : QRat} (xs : List Bool) :
    evalHarmGate alpha rho (xs.count true) xs.length = .admit ↔
      (0 < alpha ∧ alpha < 1) ∧ (0 ≤ rho ∧ rho < 1) ∧
        1 / alpha ≤ wealth allIn (xs.map (harmPayoff rho)) := by
  have hle : xs.count true ≤ xs.length := List.count_le_length
  unfold evalHarmGate
  rw [wealth_harmPayoff]
  split
  · next h =>
    constructor
    · intro hv
      split at hv
      · next hw => exact ⟨h.1, h.2.1, hw⟩
      · cases hv
    · intro ⟨_, _, hw⟩
      exact ite_eq_left hw
  · next h =>
    constructor
    · intro hv; cases hv
    · intro ⟨ha, hr, _⟩
      exact absurd ⟨ha, hr, hle⟩ h

end PCC
