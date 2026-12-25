/-
  HostKey.lean — Unbounded semantic & algebraic falsification spec for XOps v2
  SSH host key trust, host certificate verification, @revoked dominance,
  port-22 known_hosts pattern matching, ASCII folding, and wildcard globbing.
  Standalone pure Lean 4 stdlib. Check with: `lean specs/lean/HostKey.lean`
-/
namespace HostKeySpec

/-! ## 1. Strict ASCII Folding vs Unicode Folding & Glob Wildcard Matching -/

def toLowerCharASCII (c : Char) : Char := if 'A' ≤ c ∧ c ≤ 'Z' then Char.ofNat (c.toNat + 32) else c
def toLowerASCII (s : List Char) : List Char := s.map toLowerCharASCII
/-- Models Go `strings.ToLower` Unicode folding for Kelvin sign U+212A ('K' -> 'k'). -/
def toLowerCharUnicode (c : Char) : Char := if c.toNat == 0x212A then 'k' else toLowerCharASCII c
def toLowerUnicode (s : List Char) : List Char := s.map toLowerCharUnicode

/-- Independent declarative NFA semantics for OpenSSH `*` / `?` wildcard patterns. -/
inductive globSpec : List Char → List Char → Prop where
  | nil : globSpec [] []
  | any {p t : List Char} {x : Char} : globSpec p t → globSpec ('?' :: p) (x :: t)
  | lit {p t : List Char} {c : Char} : c ≠ '*' → c ≠ '?' → globSpec p t → globSpec (c :: p) (c :: t)
  | starNil {p t : List Char} : globSpec p t → globSpec ('*' :: p) t
  | starCons {p t : List Char} {x : Char} : globSpec ('*' :: p) t → globSpec ('*' :: p) (x :: t)

/-- Pre-fix `parse.go:matchWildcard`: checked `? || pat == txt` BEFORE `*`. -/
def matchWildcardPreLoop : Nat → List Char → List Char → Option (List Char × List Char) → Bool
  | 0, _, _, _ => false
  | _ + 1, pCur, [], _ => pCur.all (· == '*')
  | f + 1, pc :: ps, tc :: ts, star =>
    if pc == '?' || pc == tc then matchWildcardPreLoop f ps ts star
    else if pc == '*' then matchWildcardPreLoop f ps (tc :: ts) (some (ps, tc :: ts))
    else match star with | some (pS, _ :: ms) => matchWildcardPreLoop f pS ms (some (pS, ms)) | _ => false
  | f + 1, [], _ :: _, star =>
    match star with | some (pS, _ :: ms) => matchWildcardPreLoop f pS ms (some (pS, ms)) | _ => false
def matchWildcardPre (pat txt : List Char) : Bool :=
  matchWildcardPreLoop (txt.length * (pat.length + 1) + pat.length + 1) pat txt none

/-- Post-fix `parse.go:matchWildcard`: checks `*` BEFORE `? || pat == txt`. -/
def matchWildcardLoop : Nat → List Char → List Char → Option (List Char × List Char) → Bool
  | 0, _, _, _ => false
  | _ + 1, pCur, [], _ => pCur.all (· == '*')
  | f + 1, pc :: ps, tc :: ts, star =>
    if pc == '*' then matchWildcardLoop f ps (tc :: ts) (some (ps, tc :: ts))
    else if pc == '?' || pc == tc then matchWildcardLoop f ps ts star
    else match star with | some (pS, _ :: ms) => matchWildcardLoop f pS ms (some (pS, ms)) | _ => false
  | f + 1, [], _ :: _, star =>
    match star with | some (pS, _ :: ms) => matchWildcardLoop f pS ms (some (pS, ms)) | _ => false
def matchWildcard (pat txt : List Char) : Bool :=
  matchWildcardLoop (txt.length * (pat.length + 1) + pat.length + 1) pat txt none

private def backtrackStep (f : Nat) : Option (List Char × List Char) → Bool
  | some (pS, _ :: ms) => matchWildcardLoop f pS ms (some (pS, ms))
  | _ => false

private theorem all_star_iff_glob_nil : ∀ p, p.all (· == '*') = true ↔ globSpec p []
  | [] => ⟨fun _ => globSpec.nil, fun _ => rfl⟩
  | _ :: ps => ⟨fun h => by
      simp only [List.all_cons, Bool.and_eq_true, beq_iff_eq] at h
      rcases h with ⟨rfl, hps⟩; exact globSpec.starNil ((all_star_iff_glob_nil ps).mp hps),
    fun h => by cases h with | starNil h' => simpa using (all_star_iff_glob_nil ps).mpr h'⟩

private theorem globSpec_nonStar_le {p t} (h : globSpec p t) : (p.filter (· != '*')).length ≤ t.length := by
  induction h with
  | nil => simp | any _ ih | starNil _ ih => simp; omega
  | lit h1 _ _ ih => have hb : (_ != '*') = true := bne_iff_ne.mpr h1; simp [hb]; omega
  | starCons _ ih => simp only [List.length_cons]; omega
private theorem globSpec_append_starFree {p1 p2 t1 t2}
    (hNo : '*' ∉ p1) (h1 : globSpec p1 t1) (h2 : globSpec p2 t2) : globSpec (p1 ++ p2) (t1 ++ t2) := by
  induction h1 with
  | nil => simpa using h2 | any _ ih => exact globSpec.any (ih (fun hm => hNo (List.mem_cons_of_mem _ hm)))
  | lit h1 h2 _ ih => exact globSpec.lit h1 h2 (ih (fun hm => hNo (List.mem_cons_of_mem _ hm)))
  | starNil _ | starCons _ => exact absurd List.mem_cons_self hNo
private theorem globSpec_starFree_len {p t} (hNo : '*' ∉ p) (h : globSpec p t) : t.length = p.length := by
  induction h with
  | nil => rfl | any _ ih | lit _ _ _ ih => simp [ih (fun hm => hNo (List.mem_cons_of_mem _ hm))]
  | starNil _ | starCons _ => exact absurd List.mem_cons_self hNo
private theorem globSpec_starFree_split : ∀ {p1 p2 t},
    '*' ∉ p1 → globSpec (p1 ++ p2) t → ∃ t1 t2, t = t1 ++ t2 ∧ globSpec p1 t1 ∧ globSpec p2 t2
  | [], _, t, _, h => ⟨[], t, rfl, globSpec.nil, h⟩
  | c :: ps, p2, t, hNo, h => by
    have hcNe : c ≠ '*' := fun heq => hNo (heq ▸ List.mem_cons_self)
    have hNoPs : '*' ∉ ps := fun hm => hNo (List.mem_cons_of_mem _ hm)
    cases h with
    | @any _ _ x h' => rcases globSpec_starFree_split hNoPs h' with ⟨t1, t2, ht, h1, h2⟩; exact ⟨x :: t1, t2, by simp [ht], globSpec.any h1, h2⟩
    | lit h1 h2 h' => rcases globSpec_starFree_split hNoPs h' with ⟨t1, t2, ht, g1, g2⟩; exact ⟨c :: t1, t2, by simp [ht], globSpec.lit h1 h2 g1, g2⟩
    | starNil _ | starCons _ => exact absurd rfl hcNe
private theorem globSpec_star_iff_suffix {p t} : globSpec ('*' :: p) t ↔ ∃ u v, t = u ++ v ∧ globSpec p v := by
  constructor
  · intro h; generalize hEq : ('*' :: p) = q at h
    induction h with
    | nil | any _ => cases hEq | lit hne _ _ => cases hEq; exact absurd rfl hne
    | starNil h' => cases hEq; exact ⟨[], _, rfl, h'⟩
    | @starCons _ _ x _ ih => cases hEq; rcases ih rfl with ⟨u, v, ht, hv⟩; exact ⟨x :: u, v, by simp [ht], hv⟩
  · rintro ⟨u, v, rfl, hv⟩; induction u with | nil => exact globSpec.starNil hv | cons _ _ ih => exact globSpec.starCons ih
private theorem suffix_of_append_le : ∀ {a b c d : List Char}, a ++ b = c ++ d → b.length ≤ d.length → ∃ w, d = w ++ b
  | a, _, [], _, h, _ => ⟨a, h.symm⟩
  | [], _, _ :: _, _, h, _ => by have := congrArg List.length h; simp at this; omega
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

private theorem backtrack_branch {pLen f : Nat} {pCur : List Char} {tc : Char} {ts : List Char}
    {star : Option (List Char × List Char)}
    (ih : ∀ p t s, stepBound pLen p t s ≤ f → LoopInv pLen p t s → (matchWildcardLoop f p t s = true ↔ LoopTarget p t s))
    (hF : stepBound pLen pCur (tc :: ts) star ≤ f + 1) (hInv : LoopInv pLen pCur (tc :: ts) star)
    (hFail : ¬ globSpec pCur (tc :: ts)) :
    backtrackStep f star = true ↔ LoopTarget pCur (tc :: ts) star := by
  cases star with
  | none => exact ⟨fun h => Bool.noConfusion h, fun h => absurd h hFail⟩
  | some st =>
    rcases st with ⟨pS, tM⟩; rcases hInv with ⟨hPLe, pPre, tPre, rfl, hTM, hNo, hPre⟩
    cases tM with
    | nil => simp at hTM
    | cons m ms =>
      have hF' : stepBound pLen (pPre ++ pCur) ms (some (pPre ++ pCur, ms)) ≤ f := by
        simp only [stepBound, List.length_cons] at hF ⊢
        have : (ms.length + 1) * (pLen + 1) = ms.length * (pLen + 1) + (pLen + 1) := by rw [Nat.add_mul, Nat.one_mul]
        omega
      rw [backtrackStep, ih _ _ _ hF' ⟨hPLe, [], [], rfl, rfl, List.not_mem_nil, globSpec.nil⟩]
      exact globSpec_backtrack_iff hNo hPre hTM hFail

private theorem matchWildcardLoop_iff (pLen : Nat) :
    ∀ (fuel : Nat) (pCur tCur : List Char) (star : Option (List Char × List Char)),
      stepBound pLen pCur tCur star ≤ fuel → LoopInv pLen pCur tCur star →
      (matchWildcardLoop fuel pCur tCur star = true ↔ LoopTarget pCur tCur star) := by
  intro fuel; induction fuel with
  | zero => intro pCur tCur star hF; cases star <;> simp [stepBound] at hF
  | succ f ih =>
    intro pCur tCur star hF hInv
    cases tCur with
    | nil =>
      cases star with
      | none => exact all_star_iff_glob_nil pCur
      | some st =>
        rcases st with ⟨pS, tM⟩; rcases hInv with ⟨_, pPre, tPre, rfl, rfl, hNo, hPre⟩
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
              rcases st with ⟨pS, tM⟩; rcases hInv with ⟨_, _, tPre, _, rfl, _, _⟩
              simp [stepBound] at hF ⊢
              have := Nat.mul_le_mul_right (pLen + 1) (show ts.length + 1 ≤ tPre.length + (ts.length + 1) by omega); omega
          have hPsLe : ps.length ≤ pLen := by
            cases star with
            | none => simp [LoopInv] at hInv; omega
            | some st => rcases st with ⟨pS, tM⟩; rcases hInv with ⟨hL, _, _, rfl, _, _, _⟩; simp at hL; omega
          rw [ih _ _ _ hF' ⟨hPsLe, [], [], rfl, rfl, List.not_mem_nil, globSpec.nil⟩]; simp only [LoopTarget]
          cases star with
          | none => rfl
          | some st =>
            rcases st with ⟨pS, tM⟩; rcases hInv with ⟨_, pPre, tPre, rfl, rfl, hNo, hPre⟩
            refine ⟨fun hPs => globSpec.starNil (globSpec_append_starFree hNo hPre hPs), fun hBig => ?_⟩
            rcases globSpec_star_iff_suffix.mp hBig with ⟨u, v, hEq, hv⟩
            rcases globSpec_starFree_split hNo hv with ⟨v1, v2, rfl, hv1, hv2⟩
            rcases globSpec_star_iff_suffix.mp hv2 with ⟨u2, v3, rfl, hv3⟩
            have hL1 := globSpec_starFree_len hNo hv1; have hLP := globSpec_starFree_len hNo hPre
            have hApp : (u ++ v1 ++ u2) ++ v3 = tPre ++ (tc :: ts) := by simpa [List.append_assoc] using hEq.symm
            have hTot := congrArg List.length hApp; simp only [List.length_append] at hTot
            rcases suffix_of_append_le hApp (by omega) with ⟨w, hw⟩
            exact globSpec_star_iff_suffix.mpr ⟨w, v3, hw, hv3⟩
        · simp only [beq_false_of_ne hStarC, Bool.false_eq_true, ↓reduceIte]
          by_cases hM : (pc == '?' || pc == tc) = true
          · simp only [hM, ↓reduceIte]
            have hStep : globSpec [pc] [tc] := by
              simp only [Bool.or_eq_true, beq_iff_eq] at hM
              exact hM.elim (fun h => h ▸ globSpec.any globSpec.nil) (fun h =>
                h ▸ if hq : pc = '?' then hq ▸ globSpec.any globSpec.nil else globSpec.lit hStarC hq globSpec.nil)
            cases star with
            | none =>
              have hF' : stepBound pLen ps ts none ≤ f := by
                simp only [stepBound, List.length_cons] at hF ⊢
                have := Nat.mul_le_mul_right (pLen + 1) (show ts.length ≤ ts.length + 1 by omega); omega
              rw [ih _ _ _ hF' (by simp [LoopInv] at hInv ⊢; omega)]; simp only [LoopTarget]
              refine ⟨fun hPs => by simpa using globSpec_append_starFree (by simp [Ne.symm hStarC]) hStep hPs, fun hFull => ?_⟩
              cases hFull with | any h' | lit _ _ h' => exact h' | starNil _ | starCons _ => exact absurd rfl hStarC
            | some st =>
              rcases st with ⟨pS, tM⟩; rcases hInv with ⟨hPLe, pPre, tPre, rfl, rfl, hNo, hPre⟩
              have hInv' : LoopInv pLen ps ts (some (pPre ++ pc :: ps, tPre ++ tc :: ts)) :=
                ⟨hPLe, pPre ++ [pc], tPre ++ [tc], by simp [List.append_assoc], by simp [List.append_assoc],
                  fun hm => (List.mem_append.mp hm).elim hNo (fun h => by simp at h; exact hStarC h.symm),
                  globSpec_append_starFree hNo hPre hStep⟩
              simpa [LoopTarget] using ih _ _ _ (by simp [stepBound] at hF ⊢; omega) hInv'
          · simp only [hM, Bool.false_eq_true, ↓reduceIte]
            exact backtrack_branch ih hF hInv (fun h => by
              cases h with | any _ | lit _ _ _ => simp at hM | starNil _ | starCons _ => exact hStarC rfl)

theorem matchWildcard_iff_globSpec (pat txt : List Char) : matchWildcard pat txt = true ↔ globSpec pat txt :=
  matchWildcardLoop_iff pat.length _ pat txt none (Nat.le_refl _) (Nat.le_refl _)
theorem matchWildcard_star_literal_bug :
    matchWildcardPre ['*'] ['*', 'a'] = false ∧ matchWildcard ['*'] ['*', 'a'] = true ∧ globSpec ['*'] ['*', 'a'] :=
  ⟨by decide, by decide, globSpec.starCons (globSpec.starCons (globSpec.starNil globSpec.nil))⟩
theorem kelvin_unicode_fold_bypass :
    let pat := [Char.ofNat 0x212A, '.', 't', 'e', 's', 't']; let host := ['k', '.', 't', 'e', 's', 't']
    matchWildcard (toLowerUnicode pat) (toLowerUnicode host) = true ∧
    matchWildcard (toLowerASCII pat) (toLowerASCII host) = false := by decide

/-! ## 2. Port-22 Pattern Host List Evaluation -/

inductive PatternItem where | mk (negated : Bool) (pattern : List Char) deriving DecidableEq
inductive PatternVerdict where | negated | none | matched deriving DecidableEq

def matchPatternHostListPre (pats : List PatternItem) (cands : List (List Char)) : Bool :=
  let anyMatch (p : List Char) : Bool := cands.any (fun c => matchWildcard (toLowerUnicode p) (toLowerUnicode c))
  !(pats.any (fun | .mk neg p => neg && anyMatch p)) && pats.any (fun | .mk neg p => !neg && anyMatch p)
def evalPatternListSingle (pats : List PatternItem) (cand : List Char) : PatternVerdict :=
  let lowCand := toLowerASCII cand
  let hit (p : List Char) : Bool := matchWildcard (toLowerASCII p) lowCand
  if pats.any (fun | .mk neg p => neg && hit p) then .negated
  else if pats.any (fun | .mk neg p => !neg && hit p) then .matched else .none
def matchPatternHostListNaiveOr (pats : List PatternItem) (cands : List (List Char)) : Bool :=
  cands.any (fun c => evalPatternListSingle pats c == .matched)
def matchPatternHostList (pats : List PatternItem) : List (List Char) → Bool
  | [] => false
  | c :: rest => match evalPatternListSingle pats c with
    | .matched => true | .negated => false | .none => matchPatternHostList pats rest

theorem port22_revoked_negation_bypass :
    let pats := [PatternItem.mk false "*.example.com".toList, PatternItem.mk true "[*]:*".toList]
    let cands := ["app.example.com".toList, "[app.example.com]:22".toList]
    matchPatternHostListPre pats cands = false ∧ matchPatternHostList pats cands = true := by decide
theorem port22_naive_or_negation_bypass :
    let pats := [PatternItem.mk false "*".toList, PatternItem.mk true "deny.example.com".toList]
    let cands := ["deny.example.com".toList, "[deny.example.com]:22".toList]
    matchPatternHostListNaiveOr pats cands = true ∧ matchPatternHostList pats cands = false := by decide
theorem port22_explicit_bracket_compat :
    matchPatternHostList [PatternItem.mk false "[explicit22.test]:22".toList]
      ["explicit22.test".toList, "[explicit22.test]:22".toList] = true := by decide
theorem per_candidate_pattern_list_sound (pats : List PatternItem) (primary alt : List Char) :
    (evalPatternListSingle pats primary = .matched → matchPatternHostList pats [primary, alt] = true) ∧
    (evalPatternListSingle pats primary = .negated → matchPatternHostList pats [primary, alt] = false) ∧
    (evalPatternListSingle pats primary = .none →
      (matchPatternHostList pats [primary, alt] = true ↔ evalPatternListSingle pats alt = .matched)) ∧
    (matchPatternHostList pats [primary] = true ↔ evalPatternListSingle pats primary = .matched) := by
  refine ⟨fun h => by simp [matchPatternHostList, h], fun h => by simp [matchPatternHostList, h], ?_, ?_⟩
  · intro h; simp only [matchPatternHostList, h]; cases evalPatternListSingle pats alt <;> simp
  · simp only [matchPatternHostList]; cases evalPatternListSingle pats primary <;> simp

/-! ## 3. Host Trust, Certificate Trust & `@revoked` Dominance -/

inductive Marker where | regular | revoked | certAuthority deriving DecidableEq
inductive TrustStatus where | trusted | unknown | mismatch | revoked deriving DecidableEq
inductive RecordOutcome where | rejectedRevoked | alreadyRecorded | appended deriving DecidableEq
inductive Entry where | mk (marker : Marker) (matchesEP : Bool) (algo keyBlob : Nat) deriving DecidableEq
inductive PresentedKey where
  | mk (isCert : Bool) (algo keyBlob : Nat) (certParsed : Bool) (certAlgo : Nat)
       (certValid : Bool) (certHostBlob certCABlob : Nat) deriving DecidableEq

def evaluateHostTrustPre (entries : List Entry) : PresentedKey → TrustStatus
  | .mk isCert _ keyBlob certParsed _ certValid certHostBlob certCABlob =>
    let matching := entries.filter (fun | .mk _ m _ _ => m)
    if isCert then
      if !certParsed then .mismatch
      else if matching.any (fun | .mk mk _ _ kb => mk == .revoked && (kb == keyBlob || kb == certHostBlob || kb == certCABlob)) then .revoked
      else
        let cas := matching.filter (fun | .mk mk _ _ _ => mk == .certAuthority)
        if cas.isEmpty then .unknown
        else if cas.any (fun | .mk _ _ _ kb => kb == certCABlob) && certValid then .trusted else .mismatch
    else if matching.any (fun | .mk mk _ _ kb => mk == .revoked && kb == keyBlob) then .revoked
    else
      let regulars := matching.filter (fun | .mk mk _ _ _ => mk == .regular)
      if regulars.any (fun | .mk _ _ _ kb => kb == keyBlob) then .trusted
      else if !regulars.isEmpty then .mismatch else .unknown

def revokedBlobs (entries : List Entry) : List Nat :=
  (entries.filter (fun | .mk mk m _ _ => m && mk == .revoked)).map (fun | .mk _ _ _ kb => kb)
def isPresentedRevoked (entries : List Entry) : PresentedKey → Bool
  | .mk isCert _ keyBlob certParsed _ _ certHostBlob certCABlob =>
    let revs := revokedBlobs entries
    if isCert then revs.contains keyBlob || (certParsed && (revs.contains certHostBlob || revs.contains certCABlob))
    else revs.contains keyBlob
def activeRegulars (entries : List Entry) : List Entry :=
  let revs := revokedBlobs entries; entries.filter (fun | .mk mk m _ kb => m && mk == .regular && !revs.contains kb)
def activeCAs (entries : List Entry) : List Entry :=
  let revs := revokedBlobs entries; entries.filter (fun | .mk mk m _ kb => m && mk == .certAuthority && !revs.contains kb)

def evaluateHostTrust (entries : List Entry) (p : PresentedKey) : TrustStatus :=
  if isPresentedRevoked entries p then .revoked
  else match p with
  | .mk isCert algo keyBlob certParsed certAlgo certValid _ certCABlob =>
    if isCert then
      if !certParsed || certAlgo != algo then .mismatch
      else if (activeCAs entries).isEmpty then if !(activeRegulars entries).isEmpty then .mismatch else .unknown
      else if (activeCAs entries).any (fun | .mk _ _ _ kb => kb == certCABlob) && certValid then .trusted else .mismatch
    else if (activeRegulars entries).any (fun | .mk _ _ a kb => a == algo && kb == keyBlob) then .trusted
    else if !(activeRegulars entries).isEmpty then .mismatch else .unknown

def recordHostKey (entries : List Entry) (algo keyBlob : Nat) : RecordOutcome :=
  if (revokedBlobs entries).contains keyBlob then .rejectedRevoked
  else if (activeRegulars entries).any (fun | .mk _ _ a kb => a == algo && kb == keyBlob) then .alreadyRecorded else .appended

theorem pinned_cert_unknown_bug :
    let entries := [Entry.mk .regular true 1 10]; let cert := PresentedKey.mk true 2 99 true 2 true 20 30
    evaluateHostTrustPre entries cert = .unknown ∧ evaluateHostTrust entries cert = .mismatch := by decide
theorem revoked_regular_pollutes_expected :
    let entries := [Entry.mk .regular true 1 10, Entry.mk .revoked true 1 10]
    let kNew := PresentedKey.mk false 1 20 false 0 false 0 0
    evaluateHostTrustPre entries kNew = .mismatch ∧ evaluateHostTrust entries kNew = .unknown := by decide
theorem cert_algo_mismatch_bug :
    let entries := [Entry.mk .certAuthority true 1 30]; let badCert := PresentedKey.mk true 2 99 true 3 true 20 30
    evaluateHostTrustPre entries badCert = .trusted ∧ evaluateHostTrust entries badCert = .mismatch := by decide

theorem revoked_dominates_trust (entries : List Entry) (p : PresentedKey)
    (hRev : isPresentedRevoked entries p = true) : evaluateHostTrust entries p = .revoked := by simp [evaluateHostTrust, hRev]
theorem pinned_host_never_unknown (entries : List Entry) (p : PresentedKey)
    (hPinned : ∃ e ∈ activeRegulars entries, True) : evaluateHostTrust entries p ≠ .unknown := by
  have hNE : (activeRegulars entries).isEmpty = false := by
    rcases hPinned with ⟨e, he, _⟩; cases hR : activeRegulars entries with | nil => rw [hR] at he; cases he | cons _ _ => rfl
  rcases p with ⟨isCert, algo, keyBlob, certParsed, certAlgo, certValid, certHostBlob, certCABlob⟩
  unfold evaluateHostTrust
  by_cases h1 : isPresentedRevoked entries (.mk isCert algo keyBlob certParsed certAlgo certValid certHostBlob certCABlob) = true
  · simp [h1]
  · cases isCert
    · by_cases h6 : (activeRegulars entries).any (fun | .mk _ _ a kb => a == algo && kb == keyBlob) = true <;> simp [h1, h6, hNE]
    · by_cases h3 : (!certParsed || certAlgo != algo) = true
      · simp [h1, h3]
      · by_cases h4 : (activeCAs entries).isEmpty = true
        · simp [h1, h3, h4, hNE]
        · by_cases h5 : ((activeCAs entries).any (fun | .mk _ _ _ kb => kb == certCABlob) && certValid) = true <;> simp [h1, h3, h4, h5]
theorem revoked_regular_not_expected (entries : List Entry) (algo keyBlob certAlgo certHostBlob certCABlob : Nat)
    (certParsed certValid : Bool)
    (hNotRev : isPresentedRevoked entries (.mk false algo keyBlob certParsed certAlgo certValid certHostBlob certCABlob) = false)
    (hAllRevoked : ∀ mk m a kb, Entry.mk mk m a kb ∈ entries → m = true → mk = .regular → kb ∈ revokedBlobs entries) :
    evaluateHostTrust entries (.mk false algo keyBlob certParsed certAlgo certValid certHostBlob certCABlob) = .unknown := by
  have hEmpty : activeRegulars entries = [] := by
    unfold activeRegulars; rw [List.filter_eq_nil_iff]
    rintro ⟨mk, m, a, kb⟩ he; simp only [Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq]
    rintro ⟨⟨hM, hReg⟩, hNotIn⟩
    have hIn : (revokedBlobs entries).contains kb = true := List.contains_iff_mem.mpr (hAllRevoked mk m a kb he hM hReg)
    rw [hIn] at hNotIn; cases hNotIn
  simp [evaluateHostTrust, hNotRev, hEmpty]
theorem record_rejects_revoked (entries : List Entry) (algo keyBlob : Nat)
    (hRev : keyBlob ∈ revokedBlobs entries) : recordHostKey entries algo keyBlob = .rejectedRevoked := by simp [recordHostKey, hRev]

end HostKeySpec

#print axioms HostKeySpec.matchWildcard_iff_globSpec
#print axioms HostKeySpec.per_candidate_pattern_list_sound
#print axioms HostKeySpec.revoked_dominates_trust
#print axioms HostKeySpec.pinned_host_never_unknown
#print axioms HostKeySpec.revoked_regular_not_expected
#print axioms HostKeySpec.record_rejects_revoked
#print axioms HostKeySpec.pinned_cert_unknown_bug
#print axioms HostKeySpec.port22_revoked_negation_bypass
#print axioms HostKeySpec.revoked_regular_pollutes_expected
