/-
  Track B — T5a / T4 / T5b: the §5.5/§5.6 capability-chain verdict.

  The headline proof of the Lean peer. The §5.6 attenuation check is applied
  PER ADJACENT LINK by the chain walk; the global security property — a leaf's
  effective authority is a subset of the root's (delegation never broadens) —
  holds ONLY if the per-link subset relation COMPOSES, i.e. is transitive. The
  whole thing reduces to one fact about the §5.4 segment matcher:

      `matchesSeg` is TRANSITIVE.

  We prove it (no counterexample — A-LEAN-4 resolved in the spec's favour), then
  lift it through `scopeSubset` → `grantSubset` → `isAttenuated` and confirm the
  load-bearing role of the §5.5a per-link granter frame (A-LEAN-3): composition
  works *because* the shared middle link canonicalizes on the same granter frame
  on both of its edges. The verdict-factoring (T4) and termination/depth (T5b)
  results are at the bottom — low proof effort, high documentation value.

  Honesty gate (`#print axioms`) at the very bottom — no `sorryAx`.
-/
import EntityCore.Capability

namespace EntityCore.Capability.Proofs

open EntityCore.Capability

-- ── matcher reduction lemmas (the arm characterizations) ─────────────────────
--
-- K2 (formalization's K-4a, 2026-11-27): `matchesSeg` is now a top-level `/*/` step over
-- `matchesLit`, a matcher with NO wildcard arm (§5.4's subtree + exact). Until then one
-- function carried an interior-wildcard arm at every position. What changed here:
--   `ms_lead`  RESTATED: its right-hand side is `matchesLit as (h :: cs)` (was
--              `matchesSeg as (h :: cs)`, now false: `["q","x"]` vs `["*","x"]`).
--   `ms_lit`   RESTATED: right-hand side `a == b && matchesLit as bs` (was `matchesSeg`).
--   `ms_trail`, `matchesSeg_nil_cons`, `matchesSeg_nil_left`, `matchesSeg_trans`,
--   `matchesSeg_refl`, `matchesSeg_head_lit`, `matchesSegNM_trans`,
--   `wildcardPattern_peer_agnostic` — statements UNCHANGED, re-proved.
--   NEW: `ml_trail`, `ml_nil_cons`, `ml_nil_left`, `ml_cons`, `ml_lit`, `matchesLit_trans`,
--   `matchesLit_refl`, `ms_nil`, `ms_not_lead`, `lead_cases`, `matchesLit_imp_matchesSeg`.

/-- `matchesLit`: `["*"]` matches any non-empty path (arm 1). Definitional. -/
theorem ml_trail (a : String) (as : List String) : matchesLit (a :: as) ["*"] = true := rfl

/-- `matchesLit`: the empty path matches no non-empty pattern. -/
theorem ml_nil_cons (b : String) (bs : List String) : matchesLit [] (b :: bs) = false := by
  unfold matchesLit; split <;> simp_all

/-- `matchesLit`: the empty path matches only the empty pattern. -/
theorem ml_nil_left : ∀ y, matchesLit [] y = true → y = [] := by
  intro y h
  cases y with
  | nil => rfl
  | cons b bs => rw [ml_nil_cons] at h; exact absurd h Bool.false_ne_true

/-- `matchesLit`: any pattern other than `["*"]` compares its head LITERALLY — a `*` head
with more after it included, which is the K2 fix stated as an equation. -/
theorem ml_cons {a b : String} {as bs : List String} (hb : b ≠ "*" ∨ bs ≠ []) :
    matchesLit (a :: as) (b :: bs) = (a == b && matchesLit as bs) := by
  cases bs with
  | nil =>
    have hb' : b ≠ "*" := by simpa using hb
    simp [matchesLit, hb']
  | cons c cs => simp [matchesLit]

/-- `matchesLit`: a non-`*` head compares literally. -/
theorem ml_lit {a b : String} {as bs : List String} (hb : b ≠ "*") :
    matchesLit (a :: as) (b :: bs) = (a == b && matchesLit as bs) := ml_cons (Or.inl hb)

/-- `matchesLit` is transitive. Induction on `x`; the only non-literal arm is the final
`["*"]`, which needs nothing of `x` but non-emptiness, and `y` cannot BE `["*"]` unless `z`
is (a one-segment path matches a non-`["*"]` pattern only when that pattern is one literal
segment). -/
theorem matchesLit_trans : ∀ (x y z : List String),
    matchesLit x y = true → matchesLit y z = true → matchesLit x z = true := by
  intro x
  induction x with
  | nil =>
    intro y z hxy hyz
    have hy := ml_nil_left y hxy; subst hy
    have hz := ml_nil_left z hyz; subst hz
    rfl
  | cons xh xt ih =>
    intro y z hxy hyz
    cases y with
    | nil =>
      rw [show matchesLit (xh :: xt) ([] : List String) = false from rfl] at hxy
      exact absurd hxy Bool.false_ne_true
    | cons yh yt =>
      cases z with
      | nil =>
        rw [show matchesLit (yh :: yt) ([] : List String) = false from rfl] at hyz
        exact absurd hyz Bool.false_ne_true
      | cons zh zt =>
        by_cases hzt : zh = "*" ∧ zt = []
        · obtain ⟨h1, h2⟩ := hzt; subst h1; subst h2; exact ml_trail xh xt
        · have hz : zh ≠ "*" ∨ zt ≠ [] := by
            by_cases h : zh = "*"
            · exact Or.inr (fun h' => hzt ⟨h, h'⟩)
            · exact Or.inl h
          rw [ml_cons hz, Bool.and_eq_true] at hyz
          obtain ⟨hyzh, hytzt⟩ := hyz
          have hyhzh : yh = zh := eq_of_beq hyzh
          -- y is not ["*"]: else yt = [] forces zt = [] and zh = "*"
          have hy : yh ≠ "*" ∨ yt ≠ [] := by
            by_cases h : yh = "*"
            · refine Or.inr ?_
              intro hyt; subst hyt
              have := ml_nil_left zt hytzt
              exact hzt ⟨hyhzh ▸ h, this⟩
            · exact Or.inl h
          rw [ml_cons hy, Bool.and_eq_true] at hxy
          obtain ⟨hxhyh, hxtyt⟩ := hxy
          rw [ml_cons hz, Bool.and_eq_true]
          exact ⟨beq_iff_eq.mpr ((eq_of_beq hxhyh).trans hyhzh), ih yt zt hxtyt hytzt⟩

/-- `matchesLit` is reflexive. -/
theorem matchesLit_refl : ∀ x, matchesLit x x = true := by
  intro x
  induction x with
  | nil => rfl
  | cons xh xt ih =>
    by_cases h : xh = "*" ∧ xt = []
    · obtain ⟨h1, h2⟩ := h; subst h1; subst h2; rfl
    · have hb : xh ≠ "*" ∨ xt ≠ [] := by
        by_cases h' : xh = "*"
        · exact Or.inr (fun h'' => h ⟨h', h''⟩)
        · exact Or.inl h'
      rw [ml_cons hb, Bool.and_eq_true]; exact ⟨beq_iff_eq.mpr rfl, ih⟩

/-- `/*/rest` (a `*` first segment with a NON-empty tail) consumes exactly one path segment,
then matches the remainders with `matchesLit` — no second peer wildcard. Definitional.
RESTATED 2026-11-27 (K2): the right-hand side was `matchesSeg as (h :: cs)`. -/
theorem ms_lead (a : String) (as : List String) (h : String) (cs : List String) :
    matchesSeg (a :: as) ("*" :: h :: cs) = matchesLit as (h :: cs) := rfl

/-- Trailing `*` (`["*"]`, the pattern `/*`) matches any non-empty path. Definitional. -/
theorem ms_trail (a : String) (as : List String) :
    matchesSeg (a :: as) ["*"] = true := rfl

/-- Any pattern that is not `/*/…` is matched by `matchesLit` alone. -/
theorem ms_not_lead (x y : List String) (hy : ∀ h t, y ≠ "*" :: h :: t) :
    matchesSeg x y = matchesLit x y := by
  unfold matchesSeg
  split
  · exact absurd rfl (hy _ _)
  · rfl

/-- The empty path never reaches the `/*/` step. -/
theorem ms_nil (y : List String) : matchesSeg [] y = matchesLit [] y := by
  unfold matchesSeg
  split
  · contradiction
  · rfl

/-- A non-`*` pattern head matches literally.
RESTATED 2026-11-27 (K2): the right-hand side was `a == b && matchesSeg as bs`. -/
theorem ms_lit {a b : String} {as bs : List String} (hb : b ≠ "*") :
    matchesSeg (a :: as) (b :: bs) = (a == b && matchesLit as bs) := by
  rw [ms_not_lead _ _ (by intro h t he; injection he with h1; exact hb h1)]
  exact ml_lit hb

/-- The empty path never matches a non-empty pattern. -/
theorem matchesSeg_nil_cons (b : String) (bs : List String) :
    matchesSeg [] (b :: bs) = false := by
  rw [ms_nil]; exact ml_nil_cons b bs

/-- The empty path matches only the empty pattern: `matchesSeg [] y = true → y = []`. -/
theorem matchesSeg_nil_left : ∀ y, matchesSeg [] y = true → y = [] := by
  intro y h; rw [ms_nil] at h; exact ml_nil_left y h

/-- A pattern either is `/*/…` or is not. -/
theorem lead_cases (y : List String) :
    (∃ h t, y = "*" :: h :: t) ∨ (∀ h t, y ≠ "*" :: h :: t) := by
  match y with
  | "*" :: h :: t => exact Or.inl ⟨h, t, rfl⟩
  | [] => exact Or.inr (by intro h t he; cases he)
  | [a] => exact Or.inr (by intro h t he; cases he)
  | a :: b :: t =>
    by_cases ha : a = "*"
    · subst ha; exact Or.inl ⟨b, t, rfl⟩
    · exact Or.inr (by intro h t' he; injection he with h1; exact ha h1)

/-- The `/*/` step only ever answers MORE than `matchesLit`: it is a widening of the literal
matcher at the first segment and nowhere else. -/
theorem matchesLit_imp_matchesSeg (x y : List String) (h : matchesLit x y = true) :
    matchesSeg x y = true := by
  match x, y with
  | a :: as, "*" :: b :: bs =>
    rw [ms_lead]
    rw [ml_cons (Or.inr (by simp)), Bool.and_eq_true] at h
    exact h.2
  | [], y => rw [ms_nil]; exact h
  | a :: as, [] => exact absurd h (by simp [matchesLit])
  | a :: as, [b] =>
    by_cases hb : b = "*"
    · subst hb; rfl
    · rw [ms_lit hb]; rw [ml_lit hb] at h; exact h
  | a :: as, b :: c :: cs =>
    by_cases hb : b = "*"
    · subst hb; rw [ms_lead]
      rw [ml_cons (Or.inr (by simp)), Bool.and_eq_true] at h; exact h.2
    · rw [ms_lit hb]; rw [ml_lit hb] at h; exact h

-- ── T5a crux: matchesSeg is transitive ───────────────────────────────────────

/-- **The headline.** `matchesSeg` is a transitive relation on segment lists:
if path `x` matches pattern `y`, and `y` (read as a path) matches pattern `z`,
then `x` matches `z`. Statement unchanged by K2 (2026-11-27); re-proved over the
two-level matcher. Case on whether `z` is `/*/…`:
  • it is: both hypotheses reduce to the tails after the first segment, and
    `matchesLit_trans` closes (if `y` is also `/*/…`, its first step is the same one;
    if not, `matchesLit` on `y` compares its head literally and drops it);
  • it is not: `matchesSeg y z` is `matchesLit y z`. If `y` is `/*/…`, its `*` read
    as a PATH segment is literal, so `z`'s head must be `*` — i.e. `z` is `["*"]`,
    which every non-empty `x` matches; otherwise `matchesLit_trans` closes. -/
theorem matchesSeg_trans : ∀ (x y z : List String),
    matchesSeg x y = true → matchesSeg y z = true → matchesSeg x z = true := by
  intro x y z hxy hyz
  cases x with
  | nil =>
    have hy := matchesSeg_nil_left y hxy; subst hy
    have hz := matchesSeg_nil_left z hyz; subst hz
    rfl
  | cons xh xt =>
    cases y with
    | nil =>
      rw [ms_not_lead _ _ (by intro h t he; cases he)] at hxy
      exact absurd hxy (by simp [matchesLit])
    | cons yh yt =>
      rcases lead_cases z with ⟨zt0, ztr, rfl⟩ | hz
      · rw [ms_lead] at hyz; rw [ms_lead]
        rcases lead_cases (yh :: yt) with ⟨yt0, ytr, hy⟩ | hy
        · injection hy with h1 h2; subst h1; subst h2
          rw [ms_lead] at hxy; exact matchesLit_trans _ _ _ hxy hyz
        · rw [ms_not_lead _ _ hy] at hxy
          have hyt : yh ≠ "*" ∨ yt ≠ [] := by
            by_cases h : yh = "*"
            · subst h; refine Or.inr ?_; intro he; subst he
              rw [ml_nil_cons] at hyz; exact absurd hyz Bool.false_ne_true
            · exact Or.inl h
          rw [ml_cons hyt, Bool.and_eq_true] at hxy
          exact matchesLit_trans _ _ _ hxy.2 hyz
      · rw [ms_not_lead _ _ hz] at hyz ⊢
        rcases lead_cases (yh :: yt) with ⟨yt0, ytr, hy⟩ | hy
        · injection hy with h1 h2; subst h1; subst h2
          match z, hz, hyz with
          | [], _, hyz => exact absurd hyz (by simp [matchesLit])
          | ["*"], _, _ => exact ml_trail xh xt
          | zh :: zt, hz, hyz =>
            by_cases hzh : zh = "*"
            · subst hzh
              cases zt with
              | nil => exact ml_trail xh xt
              | cons c cs => exact absurd rfl (hz c cs)
            · rw [ml_lit hzh, Bool.and_eq_true] at hyz
              exact absurd (eq_of_beq hyz.1).symm hzh
        · rw [ms_not_lead _ _ hy] at hxy
          exact matchesLit_trans _ _ _ hxy hyz

#print axioms ml_trail
#print axioms ml_nil_cons
#print axioms ml_nil_left
#print axioms ml_cons
#print axioms ml_lit
#print axioms matchesLit_trans
#print axioms matchesLit_refl
#print axioms ms_lead
#print axioms ms_trail
#print axioms ms_not_lead
#print axioms ms_nil
#print axioms ms_lit
#print axioms matchesSeg_nil_cons
#print axioms matchesSeg_nil_left
#print axioms lead_cases
#print axioms matchesLit_imp_matchesSeg
#print axioms matchesSeg_trans

/-- `matchesSegNM` — the §5.4-guarded wrapper — inherits transitivity.

THIS IS THE LEMMA RULE F's CHANGE NEEDED, and it is why the guard could move onto
the attenuation path without re-deriving the T5a surface. `scopeSubset` used to call
the RAW `matchesSeg` in both arms while `covered` called the wrapper, so §5.4's
"never matches in EITHER operand" was bypassed on the attenuation path, in the
PERMISSIVE direction (K-6, 0.8.2.22: "a sentinel arm is a control-flow obligation,
not a line ... the guard MUST sit on every path that reaches the decision it
protects").

The proof is the whole argument for the wrapper existing: the sentinel cases are
discharged from the HYPOTHESES (a sentinel operand makes some antecedent false), and
the real case delegates to `matchesSeg_trans` untouched. The wrapper is why K2
(2026-11-27) could restructure `matchesSeg` without touching this proof. -/
theorem matchesSegNM_trans : ∀ (x y z : List String),
    matchesSegNM x y = true → matchesSegNM y z = true → matchesSegNM x z = true := by
  intro x y z hxy hyz
  unfold matchesSegNM at hxy hyz ⊢
  by_cases hx : x = neverMatch
  · simp [hx] at hxy
  · by_cases hy : y = neverMatch
    · simp [hy] at hxy
    · by_cases hz : z = neverMatch
      · simp [hz] at hyz
      · simp [hx, hy, hz] at hxy hyz ⊢
        exact matchesSeg_trans x y z hxy hyz

#print axioms matchesSegNM_trans

-- ── Lifting: the generic all/any composition combinator ───────────────────────

/-- The plumbing lemma that lifts a transitive per-element relation through the
`List.all`/`List.any` "every X is covered by some Y" shape. The three relations
are distinct (`R_AB`, `R_BC`, `R_AC`) so the SAME middle list `ys` is read with
`R_AB`'s right slot and `R_BC`'s left slot — this is where the §5.5a shared
granter frame becomes load-bearing (A-LEAN-3): the middle link canonicalizes on
one frame, used on both of its edges. -/
theorem all_any_compose {α} {R_AB R_BC R_AC : α → α → Bool} {xs ys zs : List α}
    (htr : ∀ x y z, R_AB x y = true → R_BC y z = true → R_AC x z = true)
    (h1 : (xs.all (fun x => ys.any (fun y => R_AB x y))) = true)
    (h2 : (ys.all (fun y => zs.any (fun z => R_BC y z))) = true) :
    (xs.all (fun x => zs.any (fun z => R_AC x z))) = true := by
  rw [List.all_eq_true]
  intro x hx
  rw [List.all_eq_true] at h1
  have hx1 := h1 x hx
  rw [List.any_eq_true] at hx1
  obtain ⟨y, hy, hxy⟩ := hx1
  rw [List.all_eq_true] at h2
  have hy2 := h2 y hy
  rw [List.any_eq_true] at hy2
  obtain ⟨z, hz, hyz⟩ := hy2
  rw [List.any_eq_true]
  exact ⟨z, hz, htr x y z hxy hyz⟩

-- ── T5a lift: scopeSubset is transitive (under the shared middle frame) ───────

/-- Transitivity of the §3.6 ID-SCOPE literal matcher, as an explicit HYPOTHESIS
rather than a derived fact — a documented scope boundary, stated so the theorems
below say exactly what they assume.

⭐ DISCHARGED 2026-11-29 (K-10): `idPatternTrans_holds : IdPatternTrans`, mathlib-free, on
the standard three axioms. The abbrev and every theorem taking it keep their statements
(the seam cites them); `allowed_chain_leaf_atten_root_of_matchable` is the capstone with
both id hypotheses supplied. The two notes below say why it STARTED as a hypothesis, and
are kept as that record.

WHY IT IS A HYPOTHESIS. `scopeSubset` became TYPED at 0.8.2.16 (F50): `handlers` and
`resources` compare with the §5.4 segment matcher, `operations` and `peers` with
§3.6's LITERAL matcher, because "an implementation on the canonicalizing reading is
non-conformant and MUST adopt the literal matcher". Before that, every dimension went
through `matchesSeg`, so the theorems below covered all four — but they covered them
against a matcher the spec forbids. The code is now conformant and the two id
dimensions need a different lemma.

WHY IT WAS NOT DERIVED HERE (until K-10). `matchesIdPattern`'s wildcard arm is
`value.startsWith (pattern.dropEnd 1)`, and in this toolchain `String.startsWith`
routes through the `String.Slice.Pattern.ForwardPattern` typeclass. Deriving prefix
transitivity plus the length reasoning the proof needs is a from-scratch string
theory — the same one `grantPattern_namespace_isolation` declines by name a few
hundred lines below, for the same reason. `grind` discharges most of the case split
and leaves exactly those string obligations.

IT IS TRUE, and the argument is short enough to record: with `z = "*"` the conclusion
is immediate; with `z` a literal both hypotheses force equality; with `z = Q ++ "/*"`
the hypothesis gives `y.startsWith (Q ++ "/")`, and since `y` is either a literal
(then `x = y`), or `"*"` (then `Q ++ "/"` — length ≥ 1, ending in `/` — cannot prefix
the one-character `"*"`, so the case is vacuous), or `P ++ "/*"`, in which case
`Q ++ "/"` is a proper prefix of `P ++ "/*"` (they differ in their last character),
hence `|Q| ≤ |P|`, hence `Q ++ "/"` prefixes `P ++ "/"` and so prefixes `x`.

HOW IT WAS DERIVED. Not by a character-level string theory: over UTF-8 BYTES, where the
public API characterizes `startsWith`/`endsWith` through `memcmpSlice_eq_true_iff`, and
the one decoding fact needed is that `*` (a UTF-8 first byte) can only end a one-byte
encoding. See the `IdPattern` section below `IdPatternRefl`.

SOUNDNESS vs COMPLETENESS, since this file insists on the distinction: assuming this
makes the theorems below CONDITIONAL, not wrong. Nothing here asserts the id arm
composes; the theorems assert that IF it does, attenuation composes — and the path
dimensions are unconditional either way, because `scopeSubset_trans`'s `.path` branch
discharges its own obligation from `matchesSegNM_trans`. -/
abbrev IdPatternTrans : Prop :=
  ∀ x y z : String, matchesIdPattern x y = true → matchesIdPattern y z = true →
    matchesIdPattern x z = true

/-- §5.6 scope subset composes along a delegation chain: if scope `A` (granted in
frame `fA`) is a subset of `B` (frame `fB`), and `B` is a subset of `C` (frame
`fC`), then `A` is a subset of `C`. The INCLUDE direction composes covariantly
(A→B→C), the EXCLUDE direction contravariantly (C→B→A) — both through the SAME
`all_any_compose`, the middle frame `fB` shared.

TYPED BY SCOPE KIND (F50, 0.8.2.16). The `.path` branch is unconditional and lifts
`matchesSegNM_trans` — the §5.4-GUARDED wrapper, which is what makes this theorem
describe the matcher the peer actually runs after RULE F moved the sentinel onto this
path. The `.id` branch lifts `IdPatternTrans`; see its note for why that one is a
hypothesis, and `idPatternTrans_holds` for its discharge. -/
theorem scopeSubset_trans (kind : ScopeKind) (hid : IdPatternTrans)
    (fA fB fC : String) (A B C : Scope)
    (h1 : scopeSubset kind fA fB A B = true) (h2 : scopeSubset kind fB fC B C = true) :
    scopeSubset kind fA fC A C = true := by
  cases kind with
  | path =>
    unfold scopeSubset at h1 h2 ⊢
    rw [Bool.and_eq_true] at h1 h2 ⊢
    refine ⟨?_, ?_⟩
    · exact all_any_compose
        (R_AB := fun x y => matchesSegNM (canonSegs fA x) (canonSegs fB y))
        (R_BC := fun y z => matchesSegNM (canonSegs fB y) (canonSegs fC z))
        (R_AC := fun x z => matchesSegNM (canonSegs fA x) (canonSegs fC z))
        (fun x y z hxy hyz => matchesSegNM_trans _ _ _ hxy hyz)
        h1.1 h2.1
    · exact all_any_compose
        (R_AB := fun x y => matchesSegNM (canonSegs fC x) (canonSegs fB y))
        (R_BC := fun y z => matchesSegNM (canonSegs fB y) (canonSegs fA z))
        (R_AC := fun x z => matchesSegNM (canonSegs fC x) (canonSegs fA z))
        (fun x y z hxy hyz => matchesSegNM_trans _ _ _ hxy hyz)
        h2.2 h1.2
  | id =>
    unfold scopeSubset at h1 h2 ⊢
    rw [Bool.and_eq_true] at h1 h2 ⊢
    refine ⟨?_, ?_⟩
    · exact all_any_compose
        (R_AB := fun x y => matchesIdPattern x y)
        (R_BC := fun y z => matchesIdPattern y z)
        (R_AC := fun x z => matchesIdPattern x z)
        (fun x y z hxy hyz => hid _ _ _ hxy hyz)
        h1.1 h2.1
    · exact all_any_compose
        (R_AB := fun x y => matchesIdPattern x y)
        (R_BC := fun y z => matchesIdPattern y z)
        (R_AC := fun x z => matchesIdPattern x z)
        (fun x y z hxy hyz => hid _ _ _ hxy hyz)
        h2.2 h1.2

#print axioms scopeSubset_trans

/-- `attenuationSubset` unfolded: all four fields are maps, parent constraints ⊆ child
constraints and child allowances ⊆ parent allowances (as `(key, value)` byte pairs). -/
theorem attenuationSubset_iff (c p : Grant) :
    attenuationSubset c p = true ↔
      ∃ cc pc ca pa, c.constraints = some cc ∧ p.constraints = some pc ∧
        c.allowances = some ca ∧ p.allowances = some pa ∧
        (∀ kv ∈ pc, kv ∈ cc) ∧ (∀ kv ∈ ca, kv ∈ pa) := by
  obtain ⟨_, _, _, _, _, ccs, cas⟩ := c
  obtain ⟨_, _, _, _, _, pcs, pas⟩ := p
  cases ccs <;> cases pcs <;> cases cas <;> cases pas <;>
    simp [attenuationSubset, List.all_eq_true]

/-- §5.5a constraint retention + allowance containment composes: constraints flow
DOWN (C's ⊆ B's ⊆ A's) and allowances flow UP (A's ⊆ B's ⊆ C's), both by membership
transitivity; a non-map anywhere already refused one of the two edges. -/
theorem attenuationSubset_trans (A B C : Grant)
    (h1 : attenuationSubset A B = true) (h2 : attenuationSubset B C = true) :
    attenuationSubset A C = true := by
  rw [attenuationSubset_iff] at h1 h2 ⊢
  obtain ⟨ac, bc, aa, ba, h1ac, h1bc, h1aa, h1ba, h1c, h1a⟩ := h1
  obtain ⟨bc', cc, ba', ca, h2bc, h2cc, h2ba, h2ca, h2c, h2a⟩ := h2
  rw [h1bc] at h2bc; cases h2bc
  rw [h1ba] at h2ba; cases h2ba
  exact ⟨ac, cc, aa, ca, h1ac, h2cc, h1aa, h2ca,
    fun kv hk => h1c kv (h2c kv hk), fun kv hk => h2a kv (h1a kv hk)⟩

/-- A grant whose two fields are maps is its own attenuation (`none` = not a map). -/
theorem attenuationSubset_refl (g : Grant)
    (hc : g.constraints.isSome = true) (ha : g.allowances.isSome = true) :
    attenuationSubset g g = true := by
  rw [attenuationSubset_iff]
  obtain ⟨cs, hcs⟩ := Option.isSome_iff_exists.mp hc
  obtain ⟨as, has⟩ := Option.isSome_iff_exists.mp ha
  exact ⟨cs, cs, as, as, hcs, hcs, has, has, fun _ h => h, fun _ h => h⟩

#print axioms attenuationSubset_iff
#print axioms attenuationSubset_trans
#print axioms attenuationSubset_refl

/-- §5.6 grant subset composes: each of the four dimensions composes via
`scopeSubset_trans`, the middle frame `fB` shared.

THE FOUR DIMENSIONS NO LONGER COMPOSE THROUGH ONE MATCHER, and the signature is where
that shows. `handlers`/`resources` are PATH-scope and compose unconditionally;
`operations`/`peers` are ID-scope (F50, 0.8.2.16) and compose through
`IdPatternTrans`, taken as a hypothesis and discharged by `idPatternTrans_holds` — see
its note. Before F50 all four went through the segment matcher and this theorem was
unconditional; it was also, for two of the four, a theorem about a matcher §3.6 calls
non-conformant. Conditional-and-about-the-right-function is the better of the two,
and stating the hypothesis is what keeps that visible. -/
theorem grantSubset_trans (hid : IdPatternTrans) (lp fA fB fC : String) (A B C : Grant)
    (h1 : grantSubset lp fA fB A B = true) (h2 : grantSubset lp fB fC B C = true) :
    grantSubset lp fA fC A C = true := by
  unfold grantSubset at h1 h2 ⊢
  simp only [Bool.and_eq_true] at h1 h2 ⊢
  obtain ⟨⟨⟨⟨⟨⟨h1wa, _⟩, h1h⟩, h1o⟩, h1r⟩, h1p⟩, h1c⟩ := h1
  obtain ⟨⟨⟨⟨⟨⟨_, h2wc⟩, h2h⟩, h2o⟩, h2r⟩, h2p⟩, h2c⟩ := h2
  exact ⟨⟨⟨⟨⟨⟨h1wa, h2wc⟩, scopeSubset_trans .path hid lp lp lp _ _ _ h1h h2h⟩,
           scopeSubset_trans .id hid lp lp lp _ _ _ h1o h2o⟩,
          scopeSubset_trans .path hid fA fB fC _ _ _ h1r h2r⟩,
         scopeSubset_trans .id hid lp lp lp _ _ _ h1p h2p⟩,
        attenuationSubset_trans A B C h1c h2c⟩

/-- **T5a, grant coverage composes.** If every grant of `A` is covered by a grant of `B`
(frames fA/fB), and every grant of `B` by one of `C` (fB/fC), then every grant of `A` is
covered by one of `C` (fA/fC) — via `grantSubset_trans` through `all_any_compose`. Hence a
leaf capability's GRANTS are a subset of the root's — delegation never broadens scope.

CONDITIONAL ON `IdPatternTrans` since F50 (0.8.2.16) typed `scope_subset`: the two
ID-scope dimensions compose through §3.6's literal matcher, whose transitivity is taken
as a hypothesis here and discharged by `idPatternTrans_holds`. See `IdPatternTrans`. -/
theorem grantsCovered_trans (hid : IdPatternTrans) (lp fA fB fC : String)
    (A B C : EntityCore.Model.Entity)
    (h1 : grantsCovered lp fA fB A B = true) (h2 : grantsCovered lp fB fC B C = true) :
    grantsCovered lp fA fC A C = true := by
  unfold grantsCovered at h1 h2 ⊢
  exact all_any_compose
    (R_AB := fun c p => grantSubset lp fA fB c p)
    (R_BC := fun c p => grantSubset lp fB fC c p)
    (R_AC := fun c p => grantSubset lp fA fC c p)
    (fun x y z hxy hyz => grantSubset_trans hid lp fA fB fC x y z hxy hyz)
    h1 h2

/-- §5.6's `expires_at` rule composes along a chain UNCONDITIONALLY (landed §5.6's
nil-vs-finite rule, restored by post-0.8.3.25 rev 14 S-8, 2026-10-12): if `A ≤ B` and
`B ≤ C` in the "absent is infinite" order then `A ≤ C`. A finite `C` forces a finite `B`
(else `B ≤ C` fails), which forces a finite `A`. Under revision 5's relaxation this held
only through a middle link carrying an `expires_at`, and carried that as a hypothesis. -/
theorem expiryNotLater_trans (A B C : EntityCore.Model.Entity)
    (h1 : expiryNotLater A B = true) (h2 : expiryNotLater B C = true) :
    expiryNotLater A C = true := by
  unfold expiryNotLater at h1 h2 ⊢
  cases hc : EntityCore.Model.uintField C "expires_at" with
  | none => rfl
  | some ce =>
    cases hb : EntityCore.Model.uintField B "expires_at" with
    | none => rw [hc, hb] at h2; exact absurd h2 (by simp)
    | some be =>
      cases ha : EntityCore.Model.uintField A "expires_at" with
      | none => rw [hb, ha] at h1; exact absurd h1 (by simp)
      | some ae =>
        rw [ha, hb] at h1; rw [hb, hc] at h2
        simp only [decide_eq_true_eq] at h1 h2 ⊢
        exact UInt64.le_trans h1 h2

/-- §5.6 attenuation composes along a delegation chain, both halves unconditionally:
grant coverage by `grantsCovered_trans`, expiry by `expiryNotLater_trans`. -/
theorem isAttenuated_trans (hid : IdPatternTrans) (lp fA fB fC : String)
    (A B C : EntityCore.Model.Entity)
    (h1 : isAttenuated lp fA fB A B = true) (h2 : isAttenuated lp fB fC B C = true) :
    isAttenuated lp fA fC A C = true := by
  unfold isAttenuated at h1 h2 ⊢
  simp only [Bool.and_eq_true] at h1 h2 ⊢
  exact ⟨grantsCovered_trans hid lp fA fB fC A B C h1.1 h2.1,
         expiryNotLater_trans A B C h1.2 h2.2⟩

/-- The refusal is real, not an artefact of the statement: a child with NO `expires_at`
under a parent that has one FAILS §5.6's expiry half (landed nil-vs-finite rule; replaces
revision 5's `expiryNotLater_absent_child`, which proved the withdrawn acceptance). -/
theorem expiryNotLater_absent_child_finite_parent (child parent : EntityCore.Model.Entity)
    (pe : UInt64)
    (hp : EntityCore.Model.uintField parent "expires_at" = some pe)
    (hc : EntityCore.Model.uintField child "expires_at" = none) :
    expiryNotLater child parent = false := by
  unfold expiryNotLater; rw [hp, hc]

#print axioms grantSubset_trans
#print axioms grantsCovered_trans
#print axioms expiryNotLater_trans
#print axioms isAttenuated_trans
#print axioms expiryNotLater_absent_child_finite_parent

-- ── T4: verdict factoring & time-stability ───────────────────────────────────

/-- **T4, the load-bearing factoring (A-LEAN-1).** The walk's ONLY coupling to
`now` is through the per-link `temporalOk`. If two times agree on every link's
temporal predicate, the walk returns the same verdict — `now` is otherwise inert.
This is the precise content of "the §5.10 Layer-1 verdict is a function of the
chain and Layer-1 inputs only": `now` enters at exactly one place, per link,
sampled once by the shell. -/
theorem walk_time_stable (lp : String) (n₁ n₂ : UInt64) :
    ∀ (links : List ResolvedLink) (d : Nat),
    (∀ link ∈ links, temporalOk link.entity n₁ = temporalOk link.entity n₂) →
    walk lp n₁ d links = walk lp n₂ d links := by
  intro links
  induction links with
  | nil => intro d _; rfl
  | cons link rest ih =>
    intro d h
    have hlink := h link (List.mem_cons_self ..)
    have hrest := fun l hl => h l (List.mem_cons_of_mem link hl)
    simp only [walk]
    rw [hlink, ih (d + 1) hrest]

/-- The whole §5.5 verdict is time-stable across any two times that agree on every
link's temporal predicate (the root-granter check carries no `now`). -/
theorem verifyChain_time_stable (rc : ResolvedChain) (lp : String) (n₁ n₂ : UInt64)
    (h : ∀ link ∈ rc.links, temporalOk link.entity n₁ = temporalOk link.entity n₂) :
    verifyChain rc lp n₁ = verifyChain rc lp n₂ := by
  unfold verifyChain
  rw [walk_time_stable lp n₁ n₂ rc.links 0 h]

/-- Corollary: a chain with NO temporal bounds (`not_before`/`expires_at`/`created_at`
absent on every link) yields a verdict fully independent of `now`. Time only ever
matters at an actual interval boundary — confirming A-LEAN-1's reading that the
verdict's apparent time-dependence is entirely localized to declared bounds.
(2026-10-08: S-8 makes `created_at` the interval's start when `not_before` is absent, so
a future-dated link is not yet valid; the hypothesis gained that third field.) -/
theorem verifyChain_time_independent (rc : ResolvedChain) (lp : String) (n₁ n₂ : UInt64)
    (h : ∀ link ∈ rc.links,
      EntityCore.Model.uintField link.entity "not_before" = none ∧
      EntityCore.Model.uintField link.entity "expires_at" = none ∧
      EntityCore.Model.uintField link.entity "created_at" = none) :
    verifyChain rc lp n₁ = verifyChain rc lp n₂ :=
  verifyChain_time_stable rc lp n₁ n₂ (fun link hl => by
    obtain ⟨hnb, hex, hcr⟩ := h link hl
    simp [temporalOk, linkValidity, intervalValidity, hnb, hex, hcr])

-- ── T5b: termination & the depth pre-check ───────────────────────────────────
-- `walk`/`verifyChain` are accepted as TOTAL `def`s (structural recursion on the
-- link list) — Lean machine-verifies their termination by accepting them; there
-- is no `partial`, hence no termination obligation left to state. The §4.10(b)
-- depth interception is a pure structural length predicate:

/-- The root-foreign short-circuit: a chain whose root granter is not the local
peer is denied outright (the §5.5 single-sig precondition), independent of `now`. -/
theorem verifyChain_foreign_root (rc : ResolvedChain) (lp : String) (n : UInt64)
    (h : rc.rootAuthority = .single false) : verifyChain rc lp n = .deny := by
  unfold verifyChain rootAuthorityOk; rw [h]; rfl

/-- §4.10(b): the depth interception is exactly a structural length test —
purely a function of the chain shape, with no signature/authz work, so it can be
gated BEFORE the walk to report `400 chain_depth_exceeded` distinctly from a
`403` denial (the v7.75 ruling). -/
theorem chainExceedsDepth_iff (rc : ResolvedChain) :
    chainExceedsDepth rc = true ↔ rc.links.length > 65 := by
  unfold chainExceedsDepth; exact decide_eq_true_iff

-- ── §3.6 multi-sig quorum soundness (the M3/M4/M6 record) ─────────────────────

/-- **A satisfied §3.6 root authority means a real quorum signed and the local peer
is in it.** `multiSigRootOk` cannot return `true` unless at least `threshold`
distinct signers signed (M4) AND the local peer is one of the signers (M6). The
verdict cannot grant a multi-sig root authority below threshold or excluding the
local peer. -/
theorem multiSigRootOk_quorum (signers : List ResolvedSigner) (k : Nat) (pn : Bool)
    (h : multiSigRootOk signers k pn = true) :
    k ≤ (signers.filter (·.signed)).length ∧ signers.any (·.isLocal) = true := by
  unfold multiSigRootOk at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  -- `&&` nests left here: h = ((((((pn ∧ n≥2) ∧ k≥2) ∧ k≤n) ∧ dup) ∧ local) ∧ quorum)
  exact ⟨h.2, h.1.2⟩

#print axioms walk_time_stable
#print axioms verifyChain_time_stable
#print axioms verifyChain_time_independent
#print axioms verifyChain_foreign_root
#print axioms chainExceedsDepth_iff
#print axioms multiSigRootOk_quorum

-- ── The verdict ENFORCES the per-edge check (the bridge to the security heart) ─
-- grantsCovered_trans says the §5.6 grant check COMPOSES *if applied per edge*. These
-- close the loop: an `allow` verdict PROVABLY means every adjacent edge passed
-- `edgeOk` (which contains `isAttenuated`). Step + bridge ⇒ leaf ⊆ root is then a
-- mechanical fold over the chain (reflexivity base below).

/-- One-step extraction: if the walk allows a chain with at least one delegation
edge, that edge passed `edgeOk` (grantee/granter linkage + `isAttenuated` +
caveats) AND the rest of the chain also allows. The verdict cannot say `allow`
while skipping a link's attenuation check. -/
theorem walk_allow_cons (lp : String) (now : UInt64) (d : Nat)
    (child parent : ResolvedLink) (rest : List ResolvedLink)
    (h : walk lp now d (child :: parent :: rest) = .allow) :
    edgeOk lp d child parent = true ∧ walk lp now (d + 1) (parent :: rest) = .allow := by
  -- A non-root edge's `here` is `temporalOk && delegationCaveatsReadable && (!isMultiSig && sigValid && edgeOk)`
  -- (the §3.6 multi-sig form is root-only, so it is excluded off-root). `edgeOk` is
  -- the last conjunct; extract it after splitting the gate.
  simp only [walk] at h
  split at h
  · exact absurd h (by simp)
  · split at h
    · rename_i hhere
      simp only [Bool.and_eq_true] at hhere
      -- left-nested: (temporalOk ∧ delegationCaveatsReadable) ∧ ((!isMultiSig ∧ sigValid) ∧ edgeOk)
      obtain ⟨⟨_htemporal, _hcaveats⟩, ⟨_hnotms, _hsig⟩, hedge⟩ := hhere
      exact ⟨hedge, h⟩
    · exact absurd h (by simp)

/-- The leaf's immediate delegation is genuinely attenuated: an allowed chain whose
leaf is granted by a resolvable granter has `isAttenuated` holding between leaf and
its parent under their §5.5a granter frames. (Combine with `walk_allow_cons` +
`grantsCovered_trans` to fold to leaf ⊆ root.) -/
theorem walk_allow_leaf_attenuated (lp : String) (now : UInt64) (d : Nat)
    (child parent : ResolvedLink) (rest : List ResolvedLink) (cf pf : String)
    (hcf : child.granterPeer = some cf) (hpf : parent.granterPeer = some pf)
    (h : walk lp now d (child :: parent :: rest) = .allow) :
    isAttenuated lp cf pf child.entity parent.entity = true := by
  have he := (walk_allow_cons lp now d child parent rest h).1
  unfold edgeOk at he
  rw [hcf, hpf] at he
  simp only [Bool.and_eq_true] at he
  exact he.1.2

-- ── §5.4 reflexivity (the fold base case: a 1-link chain is trivially leaf ⊆ root) ─

/-- The segment matcher is reflexive: any path matches itself as a pattern. Statement
unchanged by K2 (2026-11-27): `matchesLit` is reflexive and the `/*/` step only widens it. -/
theorem matchesSeg_refl : ∀ x, matchesSeg x x = true := fun x =>
  matchesLit_imp_matchesSeg x x (matchesLit_refl x)

-- ── §5.2 dispatch-gate soundness (the OTHER half of authority) ─────────────────
-- verifyChain proves the cap CHAIN is valid; checkPermission proves the REQUEST is
-- within the granted scope. These certify the security-critical defaults.

/-- **Deny-by-default.** A token carrying no grants can never authorize a request —
`checkPermission` returns `.deny`. (No grant ⇒ no `.any` witness ⇒ the else branch.) -/
theorem checkPermission_no_grants_deny (lp gp : String)
    (exec token : EntityCore.Model.Entity)
    (hp : String) (h : grantsOfToken token = []) :
    checkPermission lp gp exec token hp = .deny := by
  unfold checkPermission; rw [h]; rfl

/-- **Deny-by-default, at every `declaredKeys`.** The dispatch site passes the handler's
real declared constraint keys, never the default `[]`, so the statement above covers no
call that runs. This one quantifies over them (formalization `-27-a`, the L3 ask). -/
theorem checkPermission_no_grants_deny_keys (lp gp : String)
    (exec token : EntityCore.Model.Entity)
    (hp : String) (keys : List String) (h : grantsOfToken token = []) :
    checkPermission lp gp exec token hp keys = .deny := by
  unfold checkPermission; rw [h]; rfl

/-- **Excludes cannot be bypassed** (path-scope). If a value falls in a scope's exclude
set, the scope does not match it — the exclude overrides any include (§5.4
deny-override). -/
theorem matchesScope_excl_override (lp value : String) (s : Scope)
    (h : covered lp lp value s.excl = true) : matchesScope lp value s .path = false := by
  simp [matchesScope, h]

/-- **Excludes cannot be bypassed** (id-scope, 0.8.1 F40). The same deny-override holds
on the literal matcher, and is stated separately precisely because F40 makes the two
matchers distinct: a single theorem over an untyped `matchesScope` would have hidden the
very asymmetry F40 pins. -/
theorem matchesScope_id_excl_override (lp value : String) (s : Scope)
    (h : coveredId value s.excl = true) : matchesScope lp value s .id = false := by
  simp [matchesScope, h]

/-- **The id-scope matcher applies no path transform** (0.8.1 F40). A pattern in path
form (`/*/op`) matches a bare identifier only if the identifier IS that literal string —
the property that separates the conformant reading from the canonicalizing one. -/
theorem matchesIdPattern_literal (value pattern : String)
    (hstar : pattern ≠ "*") (hsuffix : pattern.endsWith "/*" = false) :
    matchesIdPattern value pattern = (value == pattern) := by
  simp [matchesIdPattern, hstar, hsuffix]

-- ── Reflexivity chain (the fold base case) ───────────────────────────────────

/-- Reflexivity of the §3.6 id matcher, the second fact this file carries rather than
derives. `matchesIdPattern x x` is true in all three arms — `"*"` by the first, a
literal by the equality arm, and `P ++ "/*"` because a string starts with itself minus
its last character — but that last arm is again `String.startsWith` over the Slice
API. Same boundary as `IdPatternTrans`, same reason, and the same discharge (K-10):
`idPatternRefl_holds`, directly below. -/
abbrev IdPatternRefl : Prop := ∀ x : String, matchesIdPattern x x = true

-- ── K-10: `IdPatternTrans` and `IdPatternRefl` DISCHARGED, mathlib-free ───────
--
-- Route (2) of formalization's K-10 (keystone's decision 2026-09-16: their patch, or
-- ours if it had not landed by the next oracle re-pin; it had not). The informal
-- argument recorded at `IdPatternTrans` is transcribed here, but over UTF-8 BYTES rather
-- than characters: this toolchain's public String API characterizes `startsWith` and
-- `endsWith` only through `memcmpSlice_eq_true_iff` (the character-level
-- `startsWith_iff` is module-private), and the byte form needs no decoding argument
-- beyond one fact — a byte that is a UTF-8 FIRST byte can only end a one-byte
-- encoding. Nothing here touches `matchesIdPattern`; the peer is byte-unchanged.

section IdPattern
open String

/-- The UTF-8 bytes of a string, as a list. -/
def idpBytes (s : String) : List UInt8 := s.toByteArray.data.toList

theorem idp_ba_prefix (A B : ByteArray) :
    A.extract 0 B.size = B.extract 0 B.size ↔ B.data.toList <+: A.data.toList := by
  rw [List.prefix_iff_eq_take, ByteArray.ext_iff]
  simp [ByteArray.data_extract]
  rw [← Array.toList_inj, Array.toList_extract]
  simp [List.extract_eq_take_drop]
  constructor <;> intro h <;> exact h.symm

/-- `startsWith` against a slice is a byte-prefix test. -/
theorem idp_startsWith_bytes (v : String) (s : Slice) :
    v.startsWith s = true ↔ idpBytes s.copy <+: idpBytes v := by
  show String.Slice.Pattern.ForwardSliceSearcher.startsWith s v.toSlice = true ↔ _
  unfold String.Slice.Pattern.ForwardSliceSearcher.startsWith
  split
  · rw [String.Slice.Pattern.Internal.memcmpSlice_eq_true_iff]
    simp only [idpBytes]
    simpa using idp_ba_prefix v.toByteArray s.copy.toByteArray
  · rename_i h
    simp only [Bool.false_eq_true, false_iff]
    intro hp
    apply h
    have := hp.length_le
    simp only [idpBytes, Array.length_toList, ByteArray.size_data] at this
    rw [String.Slice.utf8ByteSize_eq_size_toByteArray_copy, utf8ByteSize_toSlice,
      ← size_toByteArray]
    exact this

/-- `endsWith "/*"` means the last two bytes are `/` (47) and `*` (42). -/
theorem idp_endsWith_slashstar (p : String) (h : p.endsWith "/*" = true) :
    ∃ Q, idpBytes p = Q ++ [47, 42] := by
  change String.Slice.Pattern.BackwardSliceSearcher.endsWith "/*".toSlice p.toSlice = true at h
  unfold String.Slice.Pattern.BackwardSliceSearcher.endsWith at h
  split at h
  · rw [String.Slice.Pattern.Internal.memcmpSlice_eq_true_iff] at h
    simp at h
    rename_i hle
    have h2 : "/*".utf8ByteSize = 2 := by decide
    have hb : "/*".toByteArray.data.toList = [47, 42] := by decide
    simp only [utf8ByteSize_toSlice, h2] at hle h
    refine ⟨(idpBytes p).take (p.utf8ByteSize - 2), ?_⟩
    have hd : (idpBytes p).drop (p.utf8ByteSize - 2) = [47, 42] := by
      have := congrArg (fun a : ByteArray => a.data.toList) h
      simp only [ByteArray.data_extract, Array.toList_extract, List.extract_eq_take_drop] at this
      rw [hb] at this
      have hlen : ((idpBytes p).drop (p.utf8ByteSize - 2)).length = 2 := by
        simp [idpBytes, String.size_toByteArray]; omega
      have e : p.utf8ByteSize - 2 + 2 - (p.utf8ByteSize - 2) = 2 := by omega
      rw [e, List.take_of_length_le (by simpa [idpBytes] using Nat.le_of_eq hlen)] at this
      simpa [idpBytes] using this
    rw [← hd, List.take_append_drop]
  · simp at h

/-- A non-empty string is `dropEnd 1` followed by the encoding of one character. -/
theorem idp_dropEnd_one_split (p : String) (hne : p.toSlice.endPos ≠ p.toSlice.startPos) :
    ∃ c : Char, idpBytes p = idpBytes (p.dropEnd 1).copy ++ String.utf8EncodeChar c := by
  have hd : p.dropEnd 1 = p.toSlice.sliceTo (p.toSlice.endPos.prev hne) := by
    show p.toSlice.sliceTo (p.toSlice.endPos.prevn 1) = _
    rw [Slice.Pos.prevn.eq_2, dif_pos hne, Slice.Pos.prevn.eq_1]
  have hs := (Slice.Pos.splits_prev_right p.toSlice.endPos hne)
  refine ⟨(p.toSlice.endPos.prev hne).get Slice.Pos.prev_ne_endPos, ?_⟩
  have heq := hs.eq_append
  have hr : (p.toSlice.sliceFrom p.toSlice.endPos).copy = "" := by simp
  rw [hr, String.append_empty, copy_toSlice] at heq
  rw [hd]
  conv => lhs; rw [heq]
  simp [idpBytes, List.utf8Encode_singleton]

/-- If a character's encoding ends in `*` (42) — a UTF-8 FIRST byte — the encoding is
that one byte: every later byte of a multi-byte encoding is a continuation byte. -/
theorem idp_last_byte_first (B Q : List UInt8) (c : Char)
    (h : B ++ String.utf8EncodeChar c = Q ++ [47, 42]) :
    String.utf8EncodeChar c = [42] ∧ B = Q ++ [47] := by
  have hpos := Char.utf8Size_pos c
  have hlen := String.length_utf8EncodeChar c
  have hL : ∃ hi : (String.utf8EncodeChar c).length - 1 < (String.utf8EncodeChar c).length,
      (String.utf8EncodeChar c)[(String.utf8EncodeChar c).length - 1] = 42 := by
    have hl := congrArg List.length h
    simp at hl
    have h1 := congrArg (fun l => l[l.length - 1]?) h
    simp only [List.length_append] at h1
    rw [List.getElem?_append_right (by omega)] at h1
    rw [List.getElem?_append_right (by simp)] at h1
    have e : B.length + (utf8EncodeChar c).length - 1 - B.length =
        (utf8EncodeChar c).length - 1 := by omega
    rw [e] at h1
    simp at h1
    refine ⟨by omega, ?_⟩
    rw [List.getElem?_eq_getElem (by omega)] at h1
    simpa using h1
  obtain ⟨hi, h42⟩ := hL
  have hfirst : (String.utf8EncodeChar c)[(String.utf8EncodeChar c).length - 1].IsUTF8FirstByte := by
    rw [h42]; decide
  have h0 := (UInt8.isUTF8FirstByte_getElem_utf8EncodeChar (hi := hi)).1 hfirst
  have h1len : (String.utf8EncodeChar c).length = 1 := by omega
  have hsing : String.utf8EncodeChar c = [42] := by
    have h42' : (String.utf8EncodeChar c)[(String.utf8EncodeChar c).length - 1]? = some 42 := by
      rw [List.getElem?_eq_getElem hi, h42]
    obtain ⟨a, ha⟩ := List.length_eq_one_iff.1 h1len
    rw [ha] at h42' ⊢
    simpa using h42'
  refine ⟨hsing, ?_⟩
  rw [hsing, show (Q ++ [47, 42]) = (Q ++ [47]) ++ [42] by simp] at h
  exact (List.append_inj' h rfl).1

/-- The wildcard arm's shape, in bytes: `p` is its prefix `p.dropEnd 1` plus `*`, and
that prefix ends in `/`. The `/` is what makes the case analysis below close. -/
theorem idp_wild_bytes (p : String) (h : p.endsWith "/*" = true) :
    idpBytes p = idpBytes (p.dropEnd 1).copy ++ [42] ∧
      ∃ Q, idpBytes (p.dropEnd 1).copy = Q ++ [47] := by
  obtain ⟨Q0, hQ0⟩ := idp_endsWith_slashstar p h
  have hne : p.toSlice.endPos ≠ p.toSlice.startPos := by
    intro he
    have := congrArg (fun q => q.offset.byteIdx) he
    have hl := congrArg List.length hQ0
    simp [idpBytes, String.size_toByteArray] at this hl
    subst this
    simp at hl
  obtain ⟨c, hc⟩ := idp_dropEnd_one_split p hne
  rw [hQ0] at hc
  obtain ⟨h42, h47⟩ := idp_last_byte_first _ _ c hc.symm
  exact ⟨by rw [hQ0, h47]; simp, Q0, h47⟩

theorem idp_bytes_star : idpBytes "*" = [42] := by decide

end IdPattern

/-- **`IdPatternTrans` holds** — §3.6's literal id-scope matcher is transitive. The case
split is the one recorded at `IdPatternTrans`: `z = "*"` is immediate; a literal `z`
forces `y = z`; for a wildcard `z = Q/*`, `y`'s bytes start with `Q/`, so `y = "*"` is
vacuous (`Q/` cannot prefix the one byte `*`), a literal `y` forces `x = y`, and a
wildcard `y = P/*` has `Q/` as a prefix of `P/*` that is not all of it (it ends in `/`,
not `*`), hence a prefix of `P/` and so of `x`. -/
theorem idPatternTrans_holds : IdPatternTrans := by
  intro x y z hxy hyz
  by_cases hz : z = "*"
  · simp [matchesIdPattern, hz]
  by_cases hzw : z.length ≥ 2 ∧ z.endsWith "/*" = true
  · simp only [matchesIdPattern, hz, hzw, beq_iff_eq, if_false, decide_true, Bool.true_and,
      if_true] at hyz ⊢
    obtain ⟨_, Qz, hQz⟩ := idp_wild_bytes z hzw.2
    rw [idp_startsWith_bytes] at hyz ⊢
    by_cases hy : y = "*"
    · subst hy
      rw [idp_bytes_star, hQz] at hyz
      rcases Qz with _ | ⟨a, Qz⟩
      · exact absurd hyz (by decide)
      · have := hyz.length_le
        simp at this
    by_cases hyw : y.length ≥ 2 ∧ y.endsWith "/*" = true
    · simp only [matchesIdPattern, hy, hyw, beq_iff_eq, if_false, decide_true, Bool.true_and,
        if_true] at hxy
      rw [idp_startsWith_bytes] at hxy
      obtain ⟨hyb, _⟩ := idp_wild_bytes y hyw.2
      rw [hyb, List.prefix_concat_iff] at hyz
      rcases hyz with heq | hpre
      · rw [hQz] at heq
        have := (List.append_inj' heq rfl).2
        simp at this
      · exact hpre.trans hxy
    · have hyw' : ¬((decide (y.length ≥ 2) && y.endsWith "/*") = true) := by simpa using hyw
      simp [matchesIdPattern, hy, hyw'] at hxy
      subst hxy
      exact hyz
  · have hzw' : ¬((decide (z.length ≥ 2) && z.endsWith "/*") = true) := by simpa using hzw
    simp [matchesIdPattern, hz, hzw'] at hyz ⊢
    subst hyz
    simpa [matchesIdPattern, hz, hzw'] using hxy

/-- **`IdPatternRefl` holds** — a wildcard pattern starts with itself minus its `*`. -/
theorem idPatternRefl_holds : IdPatternRefl := by
  intro x
  by_cases hx : x = "*"
  · simp [matchesIdPattern, hx]
  by_cases hxw : x.length ≥ 2 ∧ x.endsWith "/*" = true
  · simp only [matchesIdPattern, hx, hxw, beq_iff_eq, if_false, decide_true, Bool.true_and,
      if_true]
    rw [idp_startsWith_bytes, (idp_wild_bytes x hxw.2).1]
    exact List.prefix_append _ _
  · have hxw' : ¬((decide (x.length ≥ 2) && x.endsWith "/*") = true) := by simpa using hxw
    simp [matchesIdPattern, hx, hxw']

/-- A scope carries no §5.4-UNMATCHABLE pattern under frame `f`.

THIS HYPOTHESIS IS NEW AND IT IS RULE F's GUARD BECOMING VISIBLE IN THE PROOF.
`scopeSubset` now compares through `matchesSegNM`, which refuses `neverMatch` in
EITHER operand — so a scope whose include list canonicalizes some pattern to the
sentinel IS NOT A SUBSET OF ITSELF, and `scopeSubset_refl` is simply false without
this condition. That is not a defect in the guard: §5.4 rules "a capability carrying
an unmatchable PATH-SCOPE pattern is INVALID", so self-subset failing on exactly those
capabilities is the guard doing its job, one layer up. Stating it is what keeps the
reflexivity chain from quietly asserting something about capabilities the spec says
do not exist. -/
def scopeMatchable (f : String) (s : Scope) : Prop :=
  (∀ p ∈ s.incl, canonSegs f p ≠ neverMatch) ∧ (∀ p ∈ s.excl, canonSegs f p ≠ neverMatch)

/-- A grant's two PATH-scope dimensions are matchable. `operations`/`peers` are
id-scope and the sentinel does not reach them (0.8.2.24, N2/N3), so they are absent
here by design rather than by omission. The grant is also WELL-TYPED: `grantSubset`
refuses an ill-typed grant on either side (attenuation reconciliation, 2026-10-02),
so an ill-typed grant is not its own subset either — the same guard-one-layer-up
reading as the sentinel. Its `constraints`/`allowances` are maps (or absent) for the
same reason: §5.5a refuses a non-map on either side (0.8.3.23). -/
def grantMatchable (lp f : String) (g : Grant) : Prop :=
  scopeMatchable lp g.handlers ∧ scopeMatchable f g.resources ∧ g.wellTyped = true
    ∧ g.constraints.isSome = true ∧ g.allowances.isSome = true

/-- Every grant a token carries is matchable. -/
def entityMatchable (lp f : String) (e : EntityCore.Model.Entity) : Prop :=
  ∀ g ∈ grantsOfToken e, grantMatchable lp f g

theorem scopeSubset_refl (kind : ScopeKind) (hidr : IdPatternRefl) (f : String) (s : Scope)
    (hm : kind = .path → scopeMatchable f s) : scopeSubset kind f f s s = true := by
  cases kind with
  | path =>
    obtain ⟨hi, he⟩ := hm rfl
    unfold scopeSubset
    rw [Bool.and_eq_true]
    refine ⟨?_, ?_⟩
    · rw [List.all_eq_true]; intro x hx; rw [List.any_eq_true]
      refine ⟨x, hx, ?_⟩
      unfold matchesSegNM
      simp [hi x hx, matchesSeg_refl]
    · rw [List.all_eq_true]; intro x hx; rw [List.any_eq_true]
      refine ⟨x, hx, ?_⟩
      unfold matchesSegNM
      simp [he x hx, matchesSeg_refl]
  | id =>
    unfold scopeSubset
    rw [Bool.and_eq_true]
    refine ⟨?_, ?_⟩ <;>
      · rw [List.all_eq_true]; intro x hx; rw [List.any_eq_true]
        exact ⟨x, hx, hidr x⟩

theorem grantSubset_refl (hidr : IdPatternRefl) (lp f : String) (g : Grant)
    (hm : grantMatchable lp f g) : grantSubset lp f f g g = true := by
  unfold grantSubset
  simp only [Bool.and_eq_true]
  exact ⟨⟨⟨⟨⟨⟨hm.2.2.1, hm.2.2.1⟩, scopeSubset_refl .path hidr _ _ (fun _ => hm.1)⟩,
           scopeSubset_refl .id hidr _ _ (by intro h; exact ScopeKind.noConfusion h)⟩,
          scopeSubset_refl .path hidr _ _ (fun _ => hm.2.1)⟩,
         scopeSubset_refl .id hidr _ _ (by intro h; exact ScopeKind.noConfusion h)⟩,
        attenuationSubset_refl g hm.2.2.2.1 hm.2.2.2.2⟩

theorem grantsCovered_refl (hidr : IdPatternRefl) (lp f : String)
    (e : EntityCore.Model.Entity) (hm : entityMatchable lp f e) :
    grantsCovered lp f f e e = true := by
  unfold grantsCovered
  rw [List.all_eq_true]; intro x hx; rw [List.any_eq_true]
  exact ⟨x, hx, grantSubset_refl hidr lp f x (hm x hx)⟩

theorem isAttenuated_refl (hidr : IdPatternRefl) (lp f : String)
    (e : EntityCore.Model.Entity) (hm : entityMatchable lp f e) :
    isAttenuated lp f f e e = true := by
  unfold isAttenuated
  rw [Bool.and_eq_true]
  refine ⟨grantsCovered_refl hidr lp f e hm, ?_⟩
  unfold expiryNotLater
  split <;> first | rfl | simp_all | exact decide_eq_true (UInt64.le_refl _)

-- ── Edge-frame extraction ────────────────────────────────────────────────────

/-- An `edgeOk` edge exposes BOTH granter frames (hard-fail on `none`, §5.5a §4)
and the `isAttenuated` step between the two link entities under those frames. -/
theorem edgeOk_atten (lp : String) (d : Nat) (child parent : ResolvedLink)
    (h : edgeOk lp d child parent = true) :
    ∃ cf pf, child.granterPeer = some cf ∧ parent.granterPeer = some pf ∧
      isAttenuated lp cf pf child.entity parent.entity = true := by
  unfold edgeOk at h
  split at h
  · rename_i cf pf hcf hpf
    simp only [Bool.and_eq_true] at h
    exact ⟨cf, pf, hcf, hpf, h.1.2⟩
  · exact absurd h (by simp)

-- ── THE CAPSTONE: an allowed chain has leaf authority ⊆ root authority ────────

/-- **End-to-end verdict soundness.** If the §5.5 walk allows a chain (leaf at the
head, root at the tail), then the leaf's GRANTS are provably covered by the root's
(`grantsCovered`), under their respective §5.5a granter frames. The verdict cannot
return `allow` for a chain whose leaf broadens the root's scope — `walk_allow_cons`
extracts each edge's `isAttenuated`, whose grant half `grantsCovered_trans` folds.
Combined with `verifyChain`'s root-granter-local check, this is the closed statement of
"a requester only ever wields authority the local peer actually delegated."

THE CONCLUSION IS `grantsCovered`, NOT `isAttenuated` (narrowed 2026-10-08 under rev 5's
S-8 relaxation). Since 2026-10-12 (rev 14: landed §5.6's nil-vs-finite rule restored) the
expiry half composes again (`expiryNotLater_trans`, now unconditional), so this could be
widened back; it is left at grants, its statement unchanged. Time is ALSO bounded per link —
`walk_allow_link_facts` gives `temporalOk` on EVERY link of an allowed chain.

THE THREE NEW HYPOTHESES ARE THE F50/RULE-F BOUNDARY REACHING THE CAPSTONE, and each
is only used where it is needed. `IdPatternTrans` and `IdPatternRefl` are the two
§3.6 literal-matcher facts, DISCHARGED since K-10 (`idPatternTrans_holds`,
`idPatternRefl_holds`); `allowed_chain_leaf_atten_root_of_matchable` below supplies them.
The `entityMatchable` condition is USED ONLY at the induction's base — the
single-link chain, where the statement degenerates to "the leaf is an attenuation of
ITSELF". Since RULE F moved §5.4's sentinel onto the attenuation path, self-subset is
false for a capability carrying an unmatchable path pattern — which §5.4 rules INVALID
anyway, so the condition excludes exactly the capabilities the spec excludes. It is
quantified over the chain rather than over the leaf because the induction reaches the
base case at the chain's LAST link, not its first. -/
theorem allowed_chain_leaf_atten_root (hid : IdPatternTrans) (hidr : IdPatternRefl)
    (lp : String) (now : UInt64) :
    ∀ (rest : List ResolvedLink) (leaf : ResolvedLink) (d : Nat) (lf : String),
    walk lp now d (leaf :: rest) = .allow → leaf.granterPeer = some lf →
    (∀ l ∈ (leaf :: rest), ∀ f, l.granterPeer = some f → entityMatchable lp f l.entity) →
    ∃ root rf, (leaf :: rest).getLast? = some root ∧ root.granterPeer = some rf ∧
      grantsCovered lp lf rf leaf.entity root.entity = true := by
  intro rest
  induction rest with
  | nil =>
    intro leaf _ lf _ hlf hm
    exact ⟨leaf, lf, rfl, hlf,
      grantsCovered_refl hidr lp lf leaf.entity (hm leaf (List.mem_cons_self ..) lf hlf)⟩
  | cons snd tl ih =>
    intro leaf d lf hwalk hlf hm
    obtain ⟨hedge, hwalk'⟩ := walk_allow_cons lp now d leaf snd tl hwalk
    obtain ⟨cf, pf, hcf, hpf, hatten⟩ := edgeOk_atten lp d leaf snd hedge
    -- cf = lf (leaf's frame is determined)
    rw [hlf] at hcf; injection hcf with hcfeq; subst hcfeq
    -- recurse on the tail chain (snd :: tl), whose leaf is snd with frame pf
    obtain ⟨root, rf, hlast, hrf, hsnd⟩ := ih snd (d + 1) pf hwalk' hpf (fun l hl f hf => hm l (List.mem_cons_of_mem _ hl) f hf)
    have hcov : grantsCovered lp lf pf leaf.entity snd.entity = true := by
      unfold isAttenuated at hatten; simp only [Bool.and_eq_true] at hatten; exact hatten.1
    refine ⟨root, rf, ?_, hrf, grantsCovered_trans hid lp lf pf rf leaf.entity snd.entity root.entity hcov hsnd⟩
    -- getLast? (leaf :: snd :: tl) = getLast? (snd :: tl)
    rw [List.getLast?_cons_cons] at *; exact hlast

/-- **The capstone with both §3.6 hypotheses discharged** (K-10): an allowed chain's
leaf grants are covered by its root's, on all four dimensions, and the only condition
left is `entityMatchable` — which excludes exactly the capabilities §5.4 rules INVALID.
`IdPatternTrans`/`IdPatternRefl` are supplied by `idPatternTrans_holds` /
`idPatternRefl_holds`; the conditional form above keeps its statement. -/
theorem allowed_chain_leaf_atten_root_of_matchable (lp : String) (now : UInt64)
    (rest : List ResolvedLink) (leaf : ResolvedLink) (d : Nat) (lf : String)
    (hwalk : walk lp now d (leaf :: rest) = .allow) (hlf : leaf.granterPeer = some lf)
    (hm : ∀ l ∈ (leaf :: rest), ∀ f, l.granterPeer = some f → entityMatchable lp f l.entity) :
    ∃ root rf, (leaf :: rest).getLast? = some root ∧ root.granterPeer = some rf ∧
      grantsCovered lp lf rf leaf.entity root.entity = true :=
  allowed_chain_leaf_atten_root idPatternTrans_holds idPatternRefl_holds lp now rest leaf d lf
    hwalk hlf hm

#print axioms walk_allow_cons
#print axioms walk_allow_leaf_attenuated
#print axioms matchesSeg_refl
#print axioms checkPermission_no_grants_deny
#print axioms checkPermission_no_grants_deny_keys
#print axioms matchesScope_excl_override
#print axioms matchesScope_id_excl_override
#print axioms matchesIdPattern_literal
#print axioms grantsCovered_refl
#print axioms isAttenuated_refl
#print axioms edgeOk_atten
#print axioms allowed_chain_leaf_atten_root
#print axioms idp_ba_prefix
#print axioms idp_startsWith_bytes
#print axioms idp_endsWith_slashstar
#print axioms idp_dropEnd_one_split
#print axioms idp_last_byte_first
#print axioms idp_wild_bytes
#print axioms idp_bytes_star
#print axioms idPatternTrans_holds
#print axioms idPatternRefl_holds
#print axioms allowed_chain_leaf_atten_root_of_matchable

-- ── Completeness: the verdict applies the FULL per-link check (not just edgeOk) ─
-- walk's gate is `here = sigValid && temporalOk && edgeOk`; the capstone extracted
-- only `edgeOk`. These name the other conjuncts so "allow ⇒ every link is signed /
-- temporally valid / grantee-resolvable / caveat-respecting" is on the record —
-- cryptographic authorship is the whole point of the verdict.

/-- One-step full extraction: an `allow` on `link :: rest` means `link` was grantee-
resolvable, temporally valid, the tail still allows, and the link is authenticated —
either a §3.6 multi-sig root (quorum verified separately by `rootAuthorityOk`) OR a
single-sig link with a valid signature. (The §3.6 widening of "every link is signed":
the root may carry its authority as a k-of-n quorum instead of one signature.) -/
theorem walk_allow_head (lp : String) (now : UInt64) (d : Nat)
    (link : ResolvedLink) (rest : List ResolvedLink)
    (h : walk lp now d (link :: rest) = .allow) :
    link.granteeResolvable = true ∧ (link.isMultiSig = true ∨ link.sigValid = true) ∧
      temporalOk link.entity now = true ∧ walk lp now (d + 1) rest = .allow := by
  -- case on `rest` so the inner `match` (and hence the `let here`) reduces to a
  -- concrete `&&`, exactly as in `walk_allow_cons`.
  cases rest with
  | nil =>
    -- root link: `here = temporalOk && (if isMultiSig then true else sigValid)`.
    -- Eliminate the inner isMultiSig `if` FIRST (so `split` later lands on the gate,
    -- not on it); `walk lp now (d+1) [] = allow` is then definitional (`rfl`).
    simp only [walk] at h
    by_cases hm : link.isMultiSig = true
    · -- multi-sig root: inner `if` is `true`, so authentication is `Or.inl hm`
      rw [if_pos hm, Bool.and_true] at h
      split at h
      · exact absurd h (by decide)
      · rename_i hgr; split at h
        · rename_i ht
          -- S-13: the gate is `temporalOk && delegationCaveatsReadable`; take the first.
          simp only [Bool.and_eq_true] at ht
          exact ⟨by simpa using hgr, Or.inl hm, ht.1, rfl⟩
        · exact absurd h (by decide)
    · -- single-sig root: inner `if` is `sigValid`;
      -- here = (temporalOk && delegationCaveatsReadable) && sigValid (S-13)
      rw [if_neg hm] at h
      split at h
      · exact absurd h (by decide)
      · rename_i hgr; split at h
        · rename_i hhere
          simp only [Bool.and_eq_true] at hhere
          exact ⟨by simpa using hgr, Or.inr hhere.2, hhere.1.1, rfl⟩
        · exact absurd h (by decide)
  | cons parent tl =>
    -- non-root link: `here = temporalOk && delegationCaveatsReadable && (!isMultiSig && sigValid && edgeOk)`.
    simp only [walk] at h
    split at h
    · exact absurd h (by decide)
    · rename_i hgr; split at h
      · rename_i hhere
        simp only [Bool.and_eq_true] at hhere
        -- left-nested: (temporalOk ∧ delegationCaveatsReadable) ∧ ((!isMultiSig ∧ sigValid) ∧ edgeOk)
        obtain ⟨⟨htemporal, _hcaveats⟩, ⟨_hnotms, hsig⟩, _hedge⟩ := hhere
        exact ⟨by simpa using hgr, Or.inr hsig, htemporal, h⟩
      · exact absurd h (by decide)

/-- **Every link in an allowed chain is authenticated, temporally valid, and grantee-
resolvable.** The verdict cannot `allow` a chain containing an unauthenticated,
expired, or dangling-grantee link. Authentication is `isMultiSig ∨ sigValid`: a §3.6
multi-sig root proves its authority by a k-of-n quorum (verified by `rootAuthorityOk`)
rather than a single signature. (Companion to `allowed_chain_leaf_atten_root`:
together they say the verdict applies the *complete* §5.5 per-link check.) -/
theorem walk_allow_link_facts (lp : String) (now : UInt64) :
    ∀ (links : List ResolvedLink) (d : Nat), walk lp now d links = .allow →
    ∀ link ∈ links, link.granteeResolvable = true ∧
      (link.isMultiSig = true ∨ link.sigValid = true) ∧
      temporalOk link.entity now = true := by
  intro links
  induction links with
  | nil => intro d _ link hl; exact absurd hl (by simp)
  | cons hd tl ih =>
    intro d h link hl
    obtain ⟨hg, hs, ht, hrest⟩ := walk_allow_head lp now d hd tl h
    cases hl with
    | head => exact ⟨hg, hs, ht⟩
    | tail _ hmem => exact ih (d + 1) hrest link hmem

/-- §5.7 delegation caveats are enforced on every edge an allowed chain traverses
(`checkDelegationCaveats` is the unnamed third conjunct of `edgeOk`). -/
theorem edgeOk_caveats (lp : String) (d : Nat) (child parent : ResolvedLink)
    (h : edgeOk lp d child parent = true) :
    checkDelegationCaveats parent.entity child.entity d = true := by
  unfold edgeOk at h
  split at h
  · simp only [Bool.and_eq_true] at h; exact h.2
  · exact absurd h (by simp)

#print axioms walk_allow_head
#print axioms walk_allow_link_facts
#print axioms edgeOk_caveats

-- ── HIGH: the §PR-8 dispatch frame split (the V2(a) invariant) ────────────────
-- The dispatch-side analogue of A-LEAN-3. In `checkResourceScope` the request
-- TARGET canonicalizes on the LOCAL frame and the GRANT's resource patterns on the
-- GRANTER frame. This is the V2(a) surface that FAILed 6-way pre-fix (a peer-local
-- resource cap wrongly authorized cross-peer, latent because granter == verifier
-- byte-collapses on self-issued caps). The invariant: a granter-framed grant
-- pattern provably cannot reach a DIFFERENT peer's namespace.

/-- The matcher forces the target's head: a literal (non-`*`) pattern head segment
`g` can only match a target whose first segment is exactly `g`. (Clean — no
`canonSegs`/`splitOn`.) -/
theorem matchesSeg_head_lit (g : String) (ct pt : List String) (hg : g ≠ "*")
    (h : matchesSeg ct (g :: pt) = true) : ct.head? = some g := by
  cases ct with
  | nil => rw [matchesSeg_nil_cons] at h; exact absurd h Bool.false_ne_true
  | cons c ct2 => rw [ms_lit hg, Bool.and_eq_true] at h; exact congrArg some (eq_of_beq h.1)

/-- `l.head? = some a` exposes the cons. -/
theorem head?_some_cons {α} {l : List α} {a : α} (h : l.head? = some a) : ∃ t, l = a :: t := by
  cases l with
  | nil => simp at h
  | cons b t => simp only [List.head?_cons, Option.some.injEq] at h; exact ⟨t, by rw [h]⟩

/-- **The V2(a) frame-split invariant (dispatch-side analogue of A-LEAN-3).** If the
grant's resource patterns are granter-framed — i.e. each canonicalizes to a head
segment equal to `granterPeer` (which is exactly what `canonSegs granterPeer` does
to a *relative* pattern, the §5.5a/§PR-8 fix) — then a target resolved into a
DIFFERENT peer's namespace (`ct.head? = some otherPeer`, `otherPeer ≠ granterPeer`)
is **not covered by any grant pattern.** A peer-relative grant cannot authorize a
foreign namespace; the byte-collapse that hid the 6-way bug (granter == verifier)
is the only case where the heads coincide.

`hframed` **scopes this theorem to §5.5a's peer-relative pattern form**, where
`canonSegs granterPeer p` roots `p` at `/{granterPeer}/…`. It is deliberately NOT
universal, and the name alone reads wider than the theorem is: §5.5a's absolute form
(`/{q}/…`, `/*/…`) passes through `canonSegs` UNFRAMED — that is how the protocol
requires cross-peer authority to be expressed (§5.5a: *"Cross-peer authority MUST be
expressed in this form"*) — so `hframed` is FALSE there, not merely unproved.
Counterexample, checked by evaluation: `canonSegs "P" "/Q/*" = ["Q", "*"]`, whose head
is `"Q"`, and `matchesSeg ["Q", "foo"] ["Q", "*"] = true`. The hypothesis is
load-bearing: remove it and the theorem is false. The isolation property for the
absolute form is a DIFFERENT theorem — `absolutePattern_names_one_peer` below.

Two corrections to what this comment used to say, both from
`entity-core-formalization`'s `PROPOSAL-DRAFT-2026-08-30-KEYSTONE-HFRAMED`:
it described `hframed` as plumbing and so implied §5.5a isolation was proved for
grant patterns generally; it is proved for one of §5.5a's three pattern forms.
And "mechanical stdlib plumbing" was wrong on its own terms even for the relative
branch — measured 2026-09-06 in the pinned toolchain (Lean 4.29.1, no mathlib):
core ships `String.splitOn` and `String.splitOnAux` and **zero theorems about
either**, and `splitOnAux` is `@[irreducible]`, well-founded over raw byte
positions, with `extract` carrying a UTF-8 validity proof. Discharging `hframed`
from a syntactic `¬ p.startsWith "/"` is therefore a from-scratch string theory,
not plumbing. What IS proved without it is `canonSegs_absolute_frame_independent`
below — the frame-independence half, which needs no `splitOn` reasoning at all.

What this theorem proves is the SECURITY LOGIC for the relative fragment: framing ⇒
namespace isolation. -/
theorem grantPattern_namespace_isolation
    (granterPeer otherPeer : String) (ct pats : List String)
    (hg : granterPeer ≠ "*") (hne : otherPeer ≠ granterPeer)
    (htgt : ct.head? = some otherPeer)
    (hframed : ∀ p ∈ pats, (canonSegs granterPeer p).head? = some granterPeer) :
    pats.any (fun p => matchesSeg ct (canonSegs granterPeer p)) = false := by
  rw [Bool.eq_false_iff, Ne, List.any_eq_true]
  rintro ⟨p, hp, hmatch⟩
  -- the grant pattern is granter-framed: canonSegs granterPeer p = granterPeer :: tl
  obtain ⟨tl, htl⟩ := head?_some_cons (hframed p hp)
  rw [htl] at hmatch
  -- matcher forces ct.head? = some granterPeer, contradicting otherPeer ≠ granterPeer
  have := matchesSeg_head_lit granterPeer ct tl hg hmatch
  rw [htgt] at this
  exact hne (Option.some.inj this)

/-- **§5.5a absolute form: canonicalization is frame-INDEPENDENT.** An absolute
pattern (`/{q}/…`, `/*/…`, `/*/*`) passes through `canonSegs` untouched, so the frame
it is canonicalized in cannot change what it denotes. This is the property §5.5a
relies on for cross-peer authority — a grant naming another peer's namespace must
mean the same thing at the granter and at the verifier — and it is the exact reason
`hframed` is false for this form rather than unproved.

No `splitOn` reasoning: both sides reduce to `splitSegs p` by the same branch. -/
theorem canonSegs_absolute_frame_independent (f1 f2 p : String)
    (hp : p.startsWith "/") : canonSegs f1 p = canonSegs f2 p := by
  unfold canonSegs; rw [if_pos hp, if_pos hp]

/-- **The absolute-form isolation theorem — the half `grantPattern_namespace_isolation`
scopes OUT.** A pattern whose canonical head is a literal peer `q` covers only `q`'s
namespace: a target resolved into any OTHER peer's namespace is not covered, in ANY
frame. `frame` is universally quantified and never constrained, which is the
frame-independence claim of `canonSegs_absolute_frame_independent` carried into the
matcher.

This is the form §5.5a MANDATES for cross-peer authority, and the form under which a
mis-scoped grant would reach a foreign namespace. Requested by
`entity-core-formalization` (`PROPOSAL-DRAFT-2026-08-30-KEYSTONE-HFRAMED` Ask 2),
whose reading that `matchesSeg_head_lit` already does the whole argument was correct:
this is shorter than the relative-form theorem because there is no framing step. -/
theorem absolutePattern_names_one_peer
    (frame q otherPeer : String) (ct : List String) (p : String)
    (hq : q ≠ "*") (hne : otherPeer ≠ q)
    (habs : (canonSegs frame p).head? = some q)
    (htgt : ct.head? = some otherPeer) :
    matchesSeg ct (canonSegs frame p) = false := by
  rw [Bool.eq_false_iff, Ne]
  intro hmatch
  obtain ⟨tl, htl⟩ := head?_some_cons habs
  rw [htl] at hmatch
  have := matchesSeg_head_lit q ct tl hq hmatch
  rw [htgt] at this
  exact hne (Option.some.inj this)

/-- **§5.5a wildcard form: the peer position is exactly what the wildcard erases.**
For a pattern whose canonical head is `*` (`/*/…`, `/*/*`), coverage does not depend
on the target's peer segment at all — the two targets differ only there and the
matcher cannot tell them apart. The property to state for this form is DELIBERATE
UNIVERSALITY, not isolation: it is the open-access form, and this says so as a
theorem rather than leaving it as the absence of one.

Completes the §5.5a table — relative (`grantPattern_namespace_isolation`), absolute
named (`absolutePattern_names_one_peer`), absolute wildcard (here). -/
theorem wildcardPattern_peer_agnostic (pt rest : List String) (c1 c2 : String) :
    matchesSeg (c1 :: rest) ("*" :: pt) = matchesSeg (c2 :: rest) ("*" :: pt) := by
  cases pt with
  | nil => simp [matchesSeg, matchesLit]
  | cons a t => simp [matchesSeg]

/-- With no request targets the resource gate has nothing to check and answers `true`
(§5.2 `check_resource_scope` loops over `effective_targets` and returns true on an empty
set). Until 2026-10-24 this was `checkResourceScope_no_targets_deny` (`= false`, via a
`!targets.isEmpty` guard the pinned pseudocode does not carry and the reference does not
implement); the guard was removed and the theorem restated to what the gate now does.
A request with no targets is still bounded by the operations/handlers/peers dimensions. -/
theorem checkResourceScope_no_targets_vacuous (lp gp : String) (resource : EntityCore.Value)
    (s : Scope) (h : EntityCore.Model.mapGet resource "targets" = none) :
    checkResourceScope lp gp resource s = true := by
  unfold checkResourceScope effectiveSurvivors; simp [h]

#print axioms matchesSeg_head_lit
#print axioms head?_some_cons
#print axioms grantPattern_namespace_isolation
#print axioms canonSegs_absolute_frame_independent
#print axioms absolutePattern_names_one_peer
#print axioms wildcardPattern_peer_agnostic
#print axioms checkResourceScope_no_targets_vacuous

end EntityCore.Capability.Proofs
