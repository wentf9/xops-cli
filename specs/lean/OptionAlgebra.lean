/-
  OptionAlgebra.lean — Unbounded semantic & algebraic falsification spec for XOps v2
  `core/domain/option` (and sibling `internal/host/openssh/match.go`):
    1. Wildcard `*`-before-literal matching (`matchASCIIWildcard` / `matchOpenSSHWildcard`)
    2. `EnvFilter` associative monoid with ordered `+PAT`/`-PAT` semantics & subsumption congruence
    3. `ProxyRoute` validity-closed monoid (no invalid-state laundering)
    4. Zero `EffectivePolicy{}` fail-closed contract (`StrictHostKeyChecking`)
    5. OpenSSH `%C` compatibility collision witness (`Option 4A`)
  Standalone pure Lean 4 stdlib. Check with: `lean specs/lean/OptionAlgebra.lean`
-/
namespace OptionAlgebraSpec

/-! ## 1. Wildcard `*`-Before-Literal Matching (`algos_env_parse.go` & `openssh/match.go`) -/

inductive globSpec : List Char → List Char → Prop where
  | nil : globSpec [] [] | any {p t x} : globSpec p t → globSpec ('?' :: p) (x :: t)
  | lit {p t c} : c ≠ '*' → c ≠ '?' → globSpec p t → globSpec (c :: p) (c :: t)
  | starNil {p t} : globSpec p t → globSpec ('*' :: p) t | starCons {p t x} : globSpec ('*' :: p) t → globSpec ('*' :: p) (x :: t)
def matchWildcardPreLoop : Nat → List Char → List Char → Option (List Char × List Char) → Bool
  | 0, _, _, _ => false | _ + 1, pCur, [], _ => pCur.all (· == '*')
  | f + 1, pc :: ps, tc :: ts, star =>
    if pc == '?' || pc == tc then matchWildcardPreLoop f ps ts star
    else if pc == '*' then matchWildcardPreLoop f ps (tc :: ts) (some (ps, tc :: ts))
    else match star with | some (pS, _ :: ms) => matchWildcardPreLoop f pS ms (some (pS, ms)) | _ => false
  | f + 1, [], _ :: _, star => match star with | some (pS, _ :: ms) => matchWildcardPreLoop f pS ms (some (pS, ms)) | _ => false
def matchASCIIWildcardPre (txt pat : List Char) : Bool := matchWildcardPreLoop (txt.length * (pat.length + 1) + pat.length + 1) pat txt none
def matchWildcardLoop : Nat → List Char → List Char → Option (List Char × List Char) → Bool
  | 0, _, _, _ => false | _ + 1, pCur, [], _ => pCur.all (· == '*')
  | f + 1, pc :: ps, tc :: ts, star =>
    if pc == '*' then matchWildcardLoop f ps (tc :: ts) (some (ps, tc :: ts))
    else if pc == '?' || pc == tc then matchWildcardLoop f ps ts star
    else match star with | some (pS, _ :: ms) => matchWildcardLoop f pS ms (some (pS, ms)) | _ => false
  | f + 1, [], _ :: _, star => match star with | some (pS, _ :: ms) => matchWildcardLoop f pS ms (some (pS, ms)) | _ => false
def matchASCIIWildcard (txt pat : List Char) : Bool := matchWildcardLoop (txt.length * (pat.length + 1) + pat.length + 1) pat txt none

private def btStep (f : Nat) : Option (List Char × List Char) → Bool
  | some (pS, _ :: ms) => matchWildcardLoop f pS ms (some (pS, ms)) | _ => false
private theorem all_star_iff_glob_nil : ∀ p, p.all (· == '*') = true ↔ globSpec p []
  | [] => ⟨fun _ => globSpec.nil, fun _ => rfl⟩
  | _ :: ps => ⟨fun h => by simp only [List.all_cons, Bool.and_eq_true, beq_iff_eq] at h; exact h.1 ▸ globSpec.starNil ((all_star_iff_glob_nil ps).mp h.2),
    fun h => by cases h with | starNil h' => simpa using (all_star_iff_glob_nil ps).mpr h'⟩
private theorem globSpec_nonStar_le {p t} (h : globSpec p t) : (p.filter (· != '*')).length ≤ t.length := by
  induction h with
  | nil => simp | any _ ih | starNil _ ih => simp; omega
  | lit h1 _ _ ih => have hb : (_ != '*') = true := bne_iff_ne.mpr h1; simp [hb]; omega
  | starCons _ ih => simp only [List.length_cons]; omega
private theorem globSpec_append_starFree {p1 p2 t1 t2} (hNo : '*' ∉ p1) (h1 : globSpec p1 t1) (h2 : globSpec p2 t2) :
    globSpec (p1 ++ p2) (t1 ++ t2) := by
  induction h1 with
  | nil => simpa using h2 | any _ ih => exact globSpec.any (ih (fun hm => hNo (List.mem_cons_of_mem _ hm)))
  | lit h1 h2 _ ih => exact globSpec.lit h1 h2 (ih (fun hm => hNo (List.mem_cons_of_mem _ hm)))
  | starNil _ | starCons _ => exact absurd List.mem_cons_self hNo
private theorem globSpec_starFree_len {p t} (hNo : '*' ∉ p) (h : globSpec p t) : t.length = p.length := by
  induction h with | nil => rfl | any _ ih | lit _ _ _ ih => simp [ih (fun hm => hNo (List.mem_cons_of_mem _ hm))] | starNil _ | starCons _ => exact absurd List.mem_cons_self hNo
private theorem globSpec_starFree_split : ∀ {p1 p2 t}, '*' ∉ p1 → globSpec (p1 ++ p2) t → ∃ t1 t2, t = t1 ++ t2 ∧ globSpec p1 t1 ∧ globSpec p2 t2
  | [], _, t, _, h => ⟨[], t, rfl, globSpec.nil, h⟩
  | c :: ps, p2, t, hNo, h => by
    have hcNe : c ≠ '*' := fun heq => hNo (heq ▸ List.mem_cons_self); have hNoPs : '*' ∉ ps := fun hm => hNo (List.mem_cons_of_mem _ hm)
    cases h with
    | @any _ _ x h' => rcases globSpec_starFree_split hNoPs h' with ⟨t1, t2, ht, h1, h2⟩; exact ⟨x :: t1, t2, by simp [ht], globSpec.any h1, h2⟩
    | lit h1 h2 h' => rcases globSpec_starFree_split hNoPs h' with ⟨t1, t2, ht, g1, g2⟩; exact ⟨c :: t1, t2, by simp [ht], globSpec.lit h1 h2 g1, g2⟩
    | starNil _ | starCons _ => exact absurd rfl hcNe
private theorem globSpec_star_iff_suffix {p t} : globSpec ('*' :: p) t ↔ ∃ u v, t = u ++ v ∧ globSpec p v := by
  constructor
  · intro h; generalize hEq : ('*' :: p) = q at h
    induction h with
    | nil | any _ => cases hEq | lit hne _ _ => cases hEq; exact absurd rfl hne | starNil h' => cases hEq; exact ⟨[], _, rfl, h'⟩
    | @starCons _ _ x _ ih => cases hEq; rcases ih rfl with ⟨u, v, ht, hv⟩; exact ⟨x :: u, v, by simp [ht], hv⟩
  · rintro ⟨u, v, rfl, hv⟩; induction u with | nil => exact globSpec.starNil hv | cons _ _ ih => exact globSpec.starCons ih
private theorem suffix_of_append_le : ∀ {a b c d : List Char}, a ++ b = c ++ d → b.length ≤ d.length → ∃ w, d = w ++ b
  | a, _, [], _, h, _ => ⟨a, h.symm⟩ | [], _, _ :: _, _, h, _ => by have := congrArg List.length h; simp at this; omega
  | _ :: _, _, _ :: _, _, h, hLe => by injection h with _ hTail; exact suffix_of_append_le hTail hLe
private theorem globSpec_backtrack_iff {pPre pCur tPre tCur ms} {m : Char}
    (hNo : '*' ∉ pPre) (hPre : globSpec pPre tPre) (hTM : m :: ms = tPre ++ tCur) (hFail : ¬ globSpec pCur tCur) :
    globSpec ('*' :: (pPre ++ pCur)) ms ↔ globSpec ('*' :: (pPre ++ pCur)) (m :: ms) := by
  refine ⟨globSpec.starCons, fun h => ?_⟩
  cases h with
  | starCons hTail => exact hTail | lit hne _ _ => exact absurd rfl hne
  | starNil hDirect =>
    rcases globSpec_starFree_split hNo hDirect with ⟨v1, v2, hvEq, hv1, hv2⟩
    have hv1Len := globSpec_starFree_len hNo hv1; have htPreLen := globSpec_starFree_len hNo hPre
    have hDrop := congrArg (List.drop tPre.length) (hTM.symm.trans hvEq)
    have hL : (tPre ++ tCur).drop tPre.length = tCur := by simp
    have hR : (v1 ++ v2).drop tPre.length = v2 := by rw [htPreLen, ← hv1Len]; simp
    exact absurd ((hL.symm.trans (hDrop.trans hR)).symm ▸ hv2) hFail

private def LoopInv (pLen : Nat) (pCur tCur : List Char) : Option (List Char × List Char) → Prop
  | none => pCur.length ≤ pLen
  | some (pS, tM) => pS.length ≤ pLen ∧ ∃ pPre tPre, pS = pPre ++ pCur ∧ tM = tPre ++ tCur ∧ '*' ∉ pPre ∧ globSpec pPre tPre
private def LoopTarget (pCur tCur : List Char) : Option (List Char × List Char) → Prop
  | none => globSpec pCur tCur | some (pS, tM) => globSpec ('*' :: pS) tM
private def stepBound (pLen : Nat) (pCur tCur : List Char) : Option (List Char × List Char) → Nat
  | none => tCur.length * (pLen + 1) + pCur.length + 1 | some (_, tM) => tM.length * (pLen + 1) + pCur.length + 1
private theorem backtrack_branch {pLen f : Nat} {pCur : List Char} {tc : Char} {ts : List Char} {star : Option (List Char × List Char)}
    (ih : ∀ p t s, stepBound pLen p t s ≤ f → LoopInv pLen p t s → (matchWildcardLoop f p t s = true ↔ LoopTarget p t s))
    (hF : stepBound pLen pCur (tc :: ts) star ≤ f + 1) (hInv : LoopInv pLen pCur (tc :: ts) star) (hFail : ¬ globSpec pCur (tc :: ts)) :
    btStep f star = true ↔ LoopTarget pCur (tc :: ts) star := by
  cases star with
  | none => exact ⟨fun h => Bool.noConfusion h, fun h => absurd h hFail⟩
  | some st =>
    rcases st with ⟨pS, tM⟩; rcases hInv with ⟨hPLe, pPre, tPre, rfl, hTM, hNo, hPre⟩
    cases tM with
    | nil => simp at hTM
    | cons m ms =>
      have hF' : stepBound pLen (pPre ++ pCur) ms (some (pPre ++ pCur, ms)) ≤ f := by
        simp only [stepBound, List.length_cons] at hF ⊢; have : (ms.length + 1) * (pLen + 1) = ms.length * (pLen + 1) + (pLen + 1) := by rw [Nat.add_mul, Nat.one_mul]
        omega
      rw [btStep, ih _ _ _ hF' ⟨hPLe, [], [], rfl, rfl, List.not_mem_nil, globSpec.nil⟩]; exact globSpec_backtrack_iff hNo hPre hTM hFail

private theorem matchWildcardLoop_iff (pLen : Nat) :
    ∀ (fuel : Nat) (pCur tCur : List Char) (star : Option (List Char × List Char)),
      stepBound pLen pCur tCur star ≤ fuel → LoopInv pLen pCur tCur star → (matchWildcardLoop fuel pCur tCur star = true ↔ LoopTarget pCur tCur star) := by
  intro fuel; induction fuel with
  | zero => intro pCur tCur star hF; cases star <;> simp [stepBound] at hF
  | succ f ih =>
    intro pCur tCur star hF hInv
    cases tCur with
    | nil =>
      cases star with
      | none => exact all_star_iff_glob_nil pCur
      | some st =>
        rcases st with ⟨_, _⟩; rcases hInv with ⟨_, pPre, tPre, rfl, rfl, hNo, hPre⟩
        simp only [matchWildcardLoop, LoopTarget, List.append_nil]
        refine ⟨fun hA => by simpa using globSpec.starNil (globSpec_append_starFree hNo hPre ((all_star_iff_glob_nil pCur).mp hA)), fun hS => ?_⟩
        rcases globSpec_star_iff_suffix.mp hS with ⟨u, v, hEq, hv⟩
        have hLenV := globSpec_nonStar_le hv
        have hFPre : pPre.filter (· != '*') = pPre := List.filter_eq_self.mpr (fun x hx => bne_iff_ne.mpr (fun h => hNo (h ▸ hx)))
        rw [List.filter_append, List.length_append, hFPre] at hLenV
        have hPreLen := globSpec_starFree_len hNo hPre; have hTLen := congrArg List.length hEq; simp at hTLen
        have hNil : pCur.filter (· != '*') = [] := List.length_eq_zero_iff.mp (by omega)
        exact List.all_eq_true.mpr (fun x hx => by simpa using (List.filter_eq_nil_iff.mp hNil) x hx)
    | cons tc ts =>
      cases pCur with
      | nil => exact backtrack_branch ih hF hInv (fun h => by cases h)
      | cons pc ps =>
        simp only [matchWildcardLoop]
        by_cases hStarC : pc = '*'
        · subst hStarC; simp only [beq_self_eq_true, ↓reduceIte]
          have hF' : stepBound pLen ps (tc :: ts) (some (ps, tc :: ts)) ≤ f := by
            cases star with
            | none => simp [stepBound] at hF ⊢; omega
            | some st =>
              rcases st with ⟨_, _⟩; rcases hInv with ⟨_, _, tPre, _, rfl, _, _⟩; simp [stepBound] at hF ⊢
              have := Nat.mul_le_mul_right (pLen + 1) (show ts.length + 1 ≤ tPre.length + (ts.length + 1) by omega); omega
          have hPsLe : ps.length ≤ pLen := by
            cases star with
            | none => simp [LoopInv] at hInv; omega
            | some st => rcases st with ⟨_, _⟩; rcases hInv with ⟨hL, _, _, rfl, _, _, _⟩; simp at hL; omega
          rw [ih _ _ _ hF' ⟨hPsLe, [], [], rfl, rfl, List.not_mem_nil, globSpec.nil⟩]; simp only [LoopTarget]
          cases star with
          | none => rfl
          | some st =>
            rcases st with ⟨_, _⟩; rcases hInv with ⟨_, pPre, tPre, rfl, rfl, hNo, hPre⟩
            refine ⟨fun hPs => globSpec.starNil (globSpec_append_starFree hNo hPre hPs), fun hBig => ?_⟩
            rcases globSpec_star_iff_suffix.mp hBig with ⟨u, v, hEq, hv⟩
            rcases globSpec_starFree_split hNo hv with ⟨v1, v2, rfl, hv1, hv2⟩
            rcases globSpec_star_iff_suffix.mp hv2 with ⟨u2, v3, rfl, hv3⟩
            have hL1 := globSpec_starFree_len hNo hv1; have hLP := globSpec_starFree_len hNo hPre
            have hApp : (u ++ v1 ++ u2) ++ v3 = tPre ++ (tc :: ts) := by simpa [List.append_assoc] using hEq.symm
            have hTot := congrArg List.length hApp; simp only [List.length_append] at hTot
            rcases suffix_of_append_le hApp (by omega) with ⟨w, hw⟩; exact globSpec_star_iff_suffix.mpr ⟨w, v3, hw, hv3⟩
        · simp only [beq_false_of_ne hStarC, Bool.false_eq_true, ↓reduceIte]
          by_cases hM : (pc == '?' || pc == tc) = true
          · simp only [hM, ↓reduceIte]
            have hStep : globSpec [pc] [tc] := by
              simp only [Bool.or_eq_true, beq_iff_eq] at hM
              exact hM.elim (fun h => h ▸ globSpec.any globSpec.nil) (fun h => h ▸ if hq : pc = '?' then hq ▸ globSpec.any globSpec.nil else globSpec.lit hStarC hq globSpec.nil)
            cases star with
            | none =>
              have hF' : stepBound pLen ps ts none ≤ f := by
                simp only [stepBound, List.length_cons] at hF ⊢; have := Nat.mul_le_mul_right (pLen + 1) (show ts.length ≤ ts.length + 1 by omega); omega
              rw [ih _ _ _ hF' (by simp [LoopInv] at hInv ⊢; omega)]; simp only [LoopTarget]
              refine ⟨fun hPs => by simpa using globSpec_append_starFree (by simp [Ne.symm hStarC]) hStep hPs, fun hFull => ?_⟩
              cases hFull with | any h' | lit _ _ h' => exact h' | starNil _ | starCons _ => exact absurd rfl hStarC
            | some st =>
              rcases st with ⟨_, _⟩; rcases hInv with ⟨hPLe, pPre, tPre, rfl, rfl, hNo, hPre⟩
              have hInv' : LoopInv pLen ps ts (some (pPre ++ pc :: ps, tPre ++ tc :: ts)) :=
                ⟨hPLe, pPre ++ [pc], tPre ++ [tc], by simp [List.append_assoc], by simp [List.append_assoc],
                  fun hm => (List.mem_append.mp hm).elim hNo (fun h => by simp at h; exact hStarC h.symm), globSpec_append_starFree hNo hPre hStep⟩
              simpa [LoopTarget] using ih _ _ _ (by simp [stepBound] at hF ⊢; omega) hInv'
          · simp only [hM, Bool.false_eq_true, ↓reduceIte]
            exact backtrack_branch ih hF hInv (fun h => by cases h with | any _ | lit _ _ _ => simp at hM | starNil _ | starCons _ => exact hStarC rfl)

theorem matchASCIIWildcard_iff_globSpec (txt pat : List Char) : matchASCIIWildcard txt pat = true ↔ globSpec pat txt :=
  matchWildcardLoop_iff pat.length _ pat txt none (Nat.le_refl _) (Nat.le_refl _)
theorem wildcard_star_literal_bug :
    matchASCIIWildcardPre ['*', 'a'] ['*'] = false ∧ matchASCIIWildcard ['*', 'a'] ['*'] = true ∧ globSpec ['*'] ['*', 'a'] :=
  ⟨by decide, by decide, globSpec.starCons (globSpec.starCons (globSpec.starNil globSpec.nil))⟩

/-! ## 2. `EnvFilter` Ordered Monoid & Subsumption Congruence (`env_filter.go`) -/

structure EnvOp where (pat : List Char) (neg : Bool) deriving DecidableEq
structure EnvFilterPre where (clear added : List (List Char)) deriving DecidableEq
def composeEnvPre (hi lo : EnvFilterPre) : EnvFilterPre :=
  ⟨lo.clear ++ hi.clear, (lo.added.filter (fun p => !hi.clear.any (fun c => matchASCIIWildcardPre p c))) ++ hi.added⟩
def matchEnvPre (f : EnvFilterPre) (name : List Char) : Bool := f.added.any (fun p => matchASCIIWildcardPre name p)
def allStars (p : List Char) : Bool := !p.isEmpty && p.all (· == '*')
def hasWildcard (p : List Char) : Bool := p.any (fun c => c == '*' || c == '?')
def envPatternSubsumes (super sub : List Char) : Bool :=
  (super == sub) || allStars super || (!hasWildcard sub && matchASCIIWildcard sub super)

private theorem globSpec_wildFree_eq : ∀ {p t}, hasWildcard p = false → globSpec p t → t = p
  | [], _, _, h => by cases h; rfl
  | c :: ps, t, hW, h => by
    simp only [hasWildcard, List.any_cons, Bool.or_eq_false_iff, beq_eq_false_iff_ne] at hW
    cases h with | any _ => exact absurd rfl hW.1.2 | starNil _ | starCons _ => exact absurd rfl hW.1.1 | lit _ _ h' => rw [globSpec_wildFree_eq hW.2 h']
private theorem allStars_matches_all {p t : List Char} (h : allStars p = true) : globSpec p t := by
  cases p with
  | nil => simp [allStars] at h
  | cons c ps =>
    simp only [allStars, List.isEmpty_cons, Bool.not_false, Bool.true_and, List.all_cons, Bool.and_eq_true, beq_iff_eq] at h
    rw [h.1]; exact globSpec_star_iff_suffix.mpr ⟨t, [], by simp, (all_star_iff_glob_nil ps).mp h.2⟩
theorem envPatternSubsumes_sound {super sub s : List Char} (hSub : envPatternSubsumes super sub = true) (hMatch : globSpec sub s) : globSpec super s := by
  simp only [envPatternSubsumes, Bool.or_eq_true, Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq] at hSub
  rcases hSub with (rfl | hAll) | ⟨hNoW, hM⟩
  · exact hMatch
  · exact allStars_matches_all hAll
  · rw [globSpec_wildFree_eq hNoW hMatch]; exact (matchASCIIWildcard_iff_globSpec sub super).mp hM
theorem envPatternSubsumes_trans {a b c : List Char} (hab : envPatternSubsumes a b = true) (hbc : envPatternSubsumes b c = true) : envPatternSubsumes a c = true := by
  simp only [envPatternSubsumes, Bool.or_eq_true, Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq] at hab hbc ⊢
  rcases hab with (rfl | hA) | ⟨hNoB, hBA⟩
  · exact hbc
  · exact Or.inl (Or.inr hA)
  · rcases hbc with (rfl | hB) | ⟨hNoC, hCB⟩
    · exact Or.inr ⟨hNoB, hBA⟩
    · cases b with | nil => simp [allStars] at hB | cons ch bs =>
        simp only [allStars, List.isEmpty_cons, Bool.not_false, Bool.true_and, List.all_cons, Bool.and_eq_true, beq_iff_eq] at hB; simp [hasWildcard, hB.1] at hNoB
    · have hEq : c = b := globSpec_wildFree_eq hNoB ((matchASCIIWildcard_iff_globSpec c b).mp hCB); exact Or.inr ⟨hNoC, hEq ▸ hBA⟩

def isSubsumedByAny (pat : List Char) (later : List EnvOp) : Bool := later.any (fun r => envPatternSubsumes r.pat pat)
def normalizeOps : List EnvOp → List EnvOp
  | [] => [] | r :: rs => let rest := normalizeOps rs; if isSubsumedByAny r.pat rest then rest else r :: rest
def envCompose (hi lo : List EnvOp) : List EnvOp := normalizeOps (lo ++ hi)
def evalOpsFrom (acc : Bool) (ops : List EnvOp) (name : List Char) : Bool :=
  ops.foldl (fun cur r => if matchASCIIWildcard name r.pat then !r.neg else cur) acc
def envMatch (ops : List EnvOp) (name : List Char) : Bool := evalOpsFrom false ops name

private theorem isSubsumedByAny_normalize (p : List Char) : ∀ rs, isSubsumedByAny p (normalizeOps rs) = isSubsumedByAny p rs
  | [] => rfl
  | r :: rs => by
    simp only [normalizeOps]; split
    · rename_i hSub; have ih := isSubsumedByAny_normalize p rs; rw [ih]; simp only [isSubsumedByAny, List.any_cons]
      cases hR : envPatternSubsumes r.pat p with
      | false => simp
      | true => simp only [Bool.true_or]; rcases List.any_eq_true.mp hSub with ⟨y, hy, hYR⟩; have hEx : isSubsumedByAny p (normalizeOps rs) = true := List.any_eq_true.mpr ⟨y, hy, envPatternSubsumes_trans hYR hR⟩; rw [ih] at hEx; exact hEx
    · have ih := isSubsumedByAny_normalize p rs; simp only [isSubsumedByAny, List.any_cons] at ih ⊢; rw [ih]
private theorem normalizeOps_idem : ∀ xs, normalizeOps (normalizeOps xs) = normalizeOps xs
  | [] => rfl
  | r :: rs => by
    simp only [normalizeOps]; split
    · exact normalizeOps_idem rs
    · rename_i hNot; simp [normalizeOps, normalizeOps_idem rs, hNot]
private theorem normalizeOps_append_right (xs ys : List EnvOp) : normalizeOps (xs ++ normalizeOps ys) = normalizeOps (xs ++ ys) := by
  induction xs with | nil => exact normalizeOps_idem ys | cons r rs ih => simp only [List.cons_append, normalizeOps, ih]
private theorem normalizeOps_append_left (xs ys : List EnvOp) : normalizeOps (normalizeOps xs ++ ys) = normalizeOps (xs ++ ys) := by
  induction xs with
  | nil => rfl
  | cons r rs ih =>
    simp only [normalizeOps]; split
    · rename_i hSub; rw [ih]; simp only [List.cons_append, normalizeOps]
      have hIn : isSubsumedByAny r.pat (normalizeOps (rs ++ ys)) = true := by rw [isSubsumedByAny_normalize, isSubsumedByAny, List.any_append]; rw [isSubsumedByAny_normalize] at hSub; simp [isSubsumedByAny] at hSub; simp [hSub]
      simp [hIn]
    · simp only [List.cons_append, normalizeOps, ih]
theorem envfilter_monoid_assoc (a b c : List EnvOp) : envCompose (envCompose a b) c = envCompose a (envCompose b c) := by
  simp only [envCompose, normalizeOps_append_right, normalizeOps_append_left, List.append_assoc]
theorem envfilter_monoid_identity (a : List EnvOp) (hNorm : normalizeOps a = a) : envCompose [] a = a ∧ envCompose a [] = a := by
  simp [envCompose, hNorm]
private theorem evalOpsFrom_override {ops : List EnvOp} {name : List Char} (a b : Bool)
    (hHit : ∃ r ∈ ops, matchASCIIWildcard name r.pat = true) : evalOpsFrom a ops name = evalOpsFrom b ops name := by
  induction ops generalizing a b with
  | nil => rcases hHit with ⟨_, hMem, _⟩; cases hMem
  | cons x xs ih =>
    simp only [evalOpsFrom, List.foldl_cons]
    by_cases hX : matchASCIIWildcard name x.pat = true
    · simp [hX]
    · simp only [hX, Bool.false_eq_true, ↓reduceIte]; rcases hHit with ⟨r, hMem, hR⟩; rcases List.mem_cons.mp hMem with rfl | hIn
      · exact absurd hR hX
      · exact ih a b ⟨r, hIn, hR⟩
private theorem evalOpsFrom_normalize (ops : List EnvOp) (name : List Char) :
    ∀ acc, evalOpsFrom acc (normalizeOps ops) name = evalOpsFrom acc ops name := by
  induction ops with
  | nil => intro _; rfl
  | cons r rs ih =>
    intro acc; simp only [normalizeOps]; split
    · rename_i hSub
      by_cases hR : matchASCIIWildcard name r.pat = true
      · rcases List.any_eq_true.mp hSub with ⟨y, hy, hYR⟩
        have hY : matchASCIIWildcard name y.pat = true := (matchASCIIWildcard_iff_globSpec name y.pat).mpr (envPatternSubsumes_sound hYR ((matchASCIIWildcard_iff_globSpec name r.pat).mp hR))
        rw [evalOpsFrom_override acc (!r.neg) ⟨y, hy, hY⟩, ih]; simp [evalOpsFrom, hR]
      · rw [ih]; simp [evalOpsFrom, hR]
    · simp only [evalOpsFrom, List.foldl_cons]; exact ih _

theorem envfilter_subtraction_sound (lo : List EnvOp) (pat name : List Char) :
    (globSpec pat name → envMatch (envCompose [⟨pat, true⟩] lo) name = false) ∧
    (¬ globSpec pat name → envMatch (envCompose [⟨pat, true⟩] lo) name = envMatch lo name) ∧
    (globSpec pat name → envMatch (envCompose [⟨pat, false⟩] lo) name = true) := by
  have hM := matchASCIIWildcard_iff_globSpec name pat
  refine ⟨fun h => ?_, fun h => ?_, fun h => ?_⟩
  · rw [envMatch, envCompose, evalOpsFrom_normalize]; simp [evalOpsFrom, List.foldl_append, hM.mpr h]
  · have hF : matchASCIIWildcard name pat = false := Bool.eq_false_iff.mpr (fun ht => h (hM.mp ht))
    rw [envMatch, envCompose, evalOpsFrom_normalize]; simp [evalOpsFrom, List.foldl_append, hF, envMatch]
  · rw [envMatch, envCompose, evalOpsFrom_normalize]; simp [evalOpsFrom, List.foldl_append, hM.mpr h]

theorem envfilter_lc_subtraction_bug :
    let loPre : EnvFilterPre := ⟨[], ["LC_*".toList]⟩; let hiPre : EnvFilterPre := ⟨["LC_CTYPE".toList], []⟩
    let loFix : List EnvOp := [⟨"LC_*".toList, false⟩]; let hiFix : List EnvOp := [⟨"LC_CTYPE".toList, true⟩]
    matchEnvPre (composeEnvPre hiPre loPre) "LC_CTYPE".toList = true ∧
    envMatch (envCompose hiFix loFix) "LC_CTYPE".toList = false ∧ envMatch (envCompose hiFix loFix) "LC_ALL".toList = true := by decide
theorem envfilter_star_qmark_wipe_bug :
    let loPre : EnvFilterPre := ⟨[], ["*".toList]⟩; let hiPre : EnvFilterPre := ⟨["?".toList], []⟩
    let loFix : List EnvOp := [⟨"*".toList, false⟩]; let hiFix : List EnvOp := [⟨"?".toList, true⟩]
    matchEnvPre (composeEnvPre hiPre loPre) "FOO".toList = false ∧
    envMatch (envCompose hiFix loFix) "FOO".toList = true ∧ envMatch (envCompose hiFix loFix) "A".toList = false := by decide

/-! ## 3. `ProxyRoute` Validity-Closed Monoid (`proxy_route.go`) -/

inductive CmdSlot where | unset | disabled | active (cmd : Nat) deriving DecidableEq
inductive ProxyRoute where
  | unset | disabled | jumpDisabled | jump (hops : Nat) (shadow : CmdSlot) | cmd (c : Nat) | invalid deriving DecidableEq
def proxyValid : ProxyRoute → Bool | .invalid => false | _ => true
def toPairPre : ProxyRoute → (Nat × CmdSlot)
  | .unset => (0, .unset) | .jumpDisabled => (1, .unset) | .disabled => (1, .disabled)
  | .jump h s => (h + 2, s) | .cmd c => (1, .active c) | .invalid => (1, .disabled)
def fromPair : (Nat × CmdSlot) → ProxyRoute
  | (0, _) => .unset | (h + 2, s) => .jump h s | (1, .active c) => .cmd c | (1, .disabled) => .disabled | (1, .unset) => .jumpDisabled
def pairCompose (a b : Nat × CmdSlot) : Nat × CmdSlot :=
  (if a.1 == 0 then b.1 else a.1, if a.2 == .unset then b.2 else a.2)
def composeProxyPre (hi lo : ProxyRoute) : ProxyRoute := fromPair (pairCompose (toPairPre hi) (toPairPre lo))
def composeProxy (hi lo : ProxyRoute) : ProxyRoute :=
  if !proxyValid hi || !proxyValid lo then .invalid else composeProxyPre hi lo

private theorem validPair_toPairPre (a : ProxyRoute) : (toPairPre a).1 ≠ 0 ∨ (toPairPre a).2 = .unset := by cases a <;> simp [toPairPre]
private theorem toPair_fromPair {p : Nat × CmdSlot} (h : p.1 ≠ 0 ∨ p.2 = .unset) : toPairPre (fromPair p) = p := by
  rcases p with ⟨j, c⟩; cases j with | zero => simp at h; subst h; rfl | succ j' => cases j' with | zero => cases c <;> rfl | succ _ => rfl
private theorem fromPair_toPair {a : ProxyRoute} (h : proxyValid a = true) : fromPair (toPairPre a) = a := by
  cases a <;> simp [proxyValid, toPairPre, fromPair] at h ⊢
private theorem proxyValid_fromPair (p : Nat × CmdSlot) : proxyValid (fromPair p) = true := by
  rcases p with ⟨j, c⟩; cases j with | zero => rfl | succ j' => cases j' with | zero => cases c <;> rfl | succ _ => rfl
private theorem validPair_compose {a b : Nat × CmdSlot} (ha : a.1 ≠ 0 ∨ a.2 = .unset) (hb : b.1 ≠ 0 ∨ b.2 = .unset) :
    (pairCompose a b).1 ≠ 0 ∨ (pairCompose a b).2 = .unset := by
  rcases a with ⟨ja, ca⟩; rcases b with ⟨jb, cb⟩
  by_cases h0 : ja = 0
  · subst h0; simp at ha; subst ha; simpa [pairCompose] using hb
  · exact Or.inl (by simp [pairCompose, h0])
private theorem pairCompose_assoc (a b c : Nat × CmdSlot) : pairCompose (pairCompose a b) c = pairCompose a (pairCompose b c) := by
  rcases a with ⟨ja, ca⟩; rcases b with ⟨jb, cb⟩; rcases c with ⟨jc, cc⟩; simp only [pairCompose, Prod.mk.injEq]
  exact ⟨by by_cases h1 : ja = 0 <;> by_cases h2 : jb = 0 <;> simp [h1, h2],
         by by_cases h1 : ca = .unset <;> by_cases h2 : cb = .unset <;> simp [h1, h2]⟩
theorem proxy_route_invalid_launder_bug :
    proxyValid (composeProxyPre .invalid .unset) = true ∧ composeProxyPre .invalid .unset = .disabled ∧
    proxyValid (composeProxy .invalid .unset) = false := by decide
theorem proxy_route_monoid_and_valid_closed (a b c : ProxyRoute) :
    proxyValid (composeProxy a b) = (proxyValid a && proxyValid b) ∧
    (proxyValid a = true → composeProxy a .unset = a ∧ composeProxy .unset a = a) ∧
    composeProxy (composeProxy a b) c = composeProxy a (composeProxy b c) := by
  have hUnset : proxyValid .unset = true := rfl; have hInv : proxyValid .invalid = false := rfl
  refine ⟨?_, ?_, ?_⟩
  · cases ha : proxyValid a <;> cases hb : proxyValid b <;> simp [composeProxy, composeProxyPre, ha, hb, hInv, proxyValid_fromPair]
  · intro ha; simp only [composeProxy, composeProxyPre, ha, hUnset, Bool.not_true, Bool.false_or, Bool.false_eq_true, ↓reduceIte]
    have hIdR : pairCompose (toPairPre a) (toPairPre .unset) = toPairPre a := by rcases h : toPairPre a with ⟨ja, ca⟩; simp [toPairPre, pairCompose]; exact ⟨Eq.symm, Eq.symm⟩
    have hIdL : pairCompose (toPairPre .unset) (toPairPre a) = toPairPre a := by simp [toPairPre, pairCompose]
    rw [hIdR, hIdL, fromPair_toPair ha]; exact ⟨rfl, rfl⟩
  · cases ha : proxyValid a <;> cases hb : proxyValid b <;> cases hc : proxyValid c <;>
      simp [composeProxy, composeProxyPre, ha, hb, hc, hInv, proxyValid_fromPair]
    rw [toPair_fromPair (validPair_compose (validPair_toPairPre a) (validPair_toPairPre b)),
        toPair_fromPair (validPair_compose (validPair_toPairPre b) (validPair_toPairPre c)), pairCompose_assoc]

/-! ## 4. Zero `EffectivePolicy{}` Fail-Closed & OpenSSH `%C` Compat Witness (`solver.go`, `percent.go`) -/

inductive SHKMode where | unset | yes | no | ask | acceptNew deriving DecidableEq
structure EffPolicy where (valid : Bool) (shk : Option SHKMode) deriving DecidableEq
def shkPre (p : EffPolicy) : SHKMode := p.shk.getD .ask
def shkPost (p : EffPolicy) : SHKMode := if p.valid then p.shk.getD .ask else .unset
theorem zero_effective_policy_fail_open_bug : shkPre ⟨false, none⟩ = .ask ∧ shkPost ⟨false, none⟩ = .unset := by decide
theorem zero_effective_policy_fail_closed (shk : Option SHKMode) : shkPost ⟨false, shk⟩ = .unset := rfl

/-- OpenSSH `%C` unseparated preimage (`Option 4A`): preserved for OpenSSH `ssh -G` / ControlMaster interop. -/
def percentCPreimage (localH targetH portS user jumpH : String) : String := localH ++ targetH ++ portS ++ user ++ jumpH
theorem percent_c_openssh_compat_collision :
    percentCPreimage "dev" "app" "22" "root" "b" = percentCPreimage "dev" "app" "22" "rootb" "" := by decide

end OptionAlgebraSpec

#print axioms OptionAlgebraSpec.matchASCIIWildcard_iff_globSpec
#print axioms OptionAlgebraSpec.wildcard_star_literal_bug
#print axioms OptionAlgebraSpec.envPatternSubsumes_sound
#print axioms OptionAlgebraSpec.envPatternSubsumes_trans
#print axioms OptionAlgebraSpec.envfilter_monoid_assoc
#print axioms OptionAlgebraSpec.envfilter_monoid_identity
#print axioms OptionAlgebraSpec.envfilter_subtraction_sound
#print axioms OptionAlgebraSpec.envfilter_lc_subtraction_bug
#print axioms OptionAlgebraSpec.envfilter_star_qmark_wipe_bug
#print axioms OptionAlgebraSpec.proxy_route_invalid_launder_bug
#print axioms OptionAlgebraSpec.proxy_route_monoid_and_valid_closed
#print axioms OptionAlgebraSpec.zero_effective_policy_fail_open_bug
#print axioms OptionAlgebraSpec.zero_effective_policy_fail_closed
#print axioms OptionAlgebraSpec.percent_c_openssh_compat_collision
