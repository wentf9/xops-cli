/-!
  specs/lean/Resolver.lean
  Standalone Lean 4 formal falsification & soundness spec for XOps v2
  `core/internal/usecase/resolver` (`synth_id`, `selection`, `exclude`,
  `explicit_filter`, `dns_budget`).
  Verify with: `lean specs/lean/Resolver.lean`
-/

namespace XOps.Resolver

/-! ### 1. Decimal Encoding & Delimiter-Split Lemmas (Unbounded `List Char`) -/

def digitChar (d : Nat) : Char := Char.ofNat (48 + d)
def natDigitsAux (n : Nat) : List Char :=
  if n < 10 then [digitChar n] else digitChar (n % 10) :: natDigitsAux (n / 10)
def natDigits (n : Nat) : List Char := (natDigitsAux n).reverse

private theorem digitChar_toNat {d : Nat} (hd : d < 10) : (digitChar d).toNat = 48 + d := by
  unfold digitChar Char.ofNat
  have hv : (48 + d).isValidChar := Or.inl (by omega)
  simp [hv, Char.ofNatAux, Char.toNat, UInt32.toNat, BitVec.toNat_ofNatLT]; omega

private theorem digitChar_inj {a b : Nat} (ha : a < 10) (hb : b < 10)
    (h : digitChar a = digitChar b) : a = b := by
  have ht := congrArg Char.toNat h; rw [digitChar_toNat ha, digitChar_toNat hb] at ht; omega

private theorem natDigitsAux_ne_nil (n : Nat) : natDigitsAux n ≠ [] := by
  unfold natDigitsAux; split <;> simp

private theorem natDigitsAux_digits (n : Nat) :
    ∀ c ∈ natDigitsAux n, 48 ≤ c.toNat ∧ c.toNat ≤ 57 := by
  induction n using Nat.strongRecOn with
  | ind n ih =>
    unfold natDigitsAux; split
    · rename_i h; intro c hc; simp at hc; subst hc; rw [digitChar_toNat h]; omega
    · rename_i h; intro c hc; simp at hc
      rcases hc with rfl | hm
      · rw [digitChar_toNat (Nat.mod_lt n (by omega))]; omega
      · exact ih (n / 10) (Nat.div_lt_self (by omega) (by omega)) c hm

theorem natDigits_digits (n : Nat) : ∀ c ∈ natDigits n, 48 ≤ c.toNat ∧ c.toNat ≤ 57 :=
  fun c hc => natDigitsAux_digits n c (List.mem_reverse.mp hc)

private theorem natDigitsAux_inj : ∀ a b, natDigitsAux a = natDigitsAux b → a = b := by
  intro a; induction a using Nat.strongRecOn with
  | ind a ih =>
    intro b h; unfold natDigitsAux at h; split at h <;> split at h
    · rename_i ha hb; injection h with h1 _; exact digitChar_inj ha hb h1
    · injection h with _ ht; exact absurd ht.symm (natDigitsAux_ne_nil _)
    · injection h with _ ht; exact absurd ht (natDigitsAux_ne_nil _)
    · rename_i ha hb; injection h with hd ht
      have hmod := digitChar_inj (Nat.mod_lt a (by omega)) (Nat.mod_lt b (by omega)) hd
      have hdiv := ih (a / 10) (Nat.div_lt_self (by omega) (by omega)) (b / 10) ht; omega

theorem natDigits_inj {a b : Nat} (h : natDigits a = natDigits b) : a = b :=
  natDigitsAux_inj a b (List.reverse_inj.mp h)

private theorem natDigits_not_mem (n : Nat) (c : Char) (hc : c.toNat < 48 ∨ 57 < c.toNat) :
    c ∉ natDigits n := fun hm => by have := natDigits_digits n c hm; omega

private theorem split_left_unique {sep : Char} :
    ∀ {a₁ a₂ b₁ b₂ : List Char},
      sep ∉ a₁ → sep ∉ a₂ → a₁ ++ sep :: b₁ = a₂ ++ sep :: b₂ → a₁ = a₂ ∧ b₁ = b₂
  | [], [], _, _, _, _, h => by injection h with _ hb; exact ⟨rfl, hb⟩
  | [], _ :: _, _, _, _, h2, h => by injection h with hc _; exact absurd (hc ▸ List.mem_cons_self) h2
  | _ :: _, [], _, _, h1, _, h => by injection h with hc _; exact absurd (hc.symm ▸ List.mem_cons_self) h1
  | _ :: _, _ :: _, _, _, h1, h2, h => by
      injection h with hc ht
      have ⟨ha, hb⟩ := split_left_unique (fun hm => h1 (List.mem_cons_of_mem _ hm))
        (fun hm => h2 (List.mem_cons_of_mem _ hm)) ht
      exact ⟨hc ▸ ha ▸ rfl, hb⟩

private theorem split_right_unique {sep : Char} {a₁ a₂ b₁ b₂ : List Char}
    (h1 : sep ∉ b₁) (h2 : sep ∉ b₂) (heq : a₁ ++ sep :: b₁ = a₂ ++ sep :: b₂) :
    a₁ = a₂ ∧ b₁ = b₂ := by
  have hrev := congrArg List.reverse heq
  simp only [List.reverse_append, List.reverse_cons, List.append_assoc, List.singleton_append] at hrev
  have ⟨hrb, hra⟩ := split_left_unique (mt List.mem_reverse.mp h1) (mt List.mem_reverse.mp h2) hrev
  exact ⟨List.reverse_inj.mp hra, List.reverse_inj.mp hrb⟩

private theorem len_prefixed_inj {s₁ s₂ r₁ r₂ : List Char}
    (h : natDigits s₁.length ++ ':' :: (s₁ ++ r₁) = natDigits s₂.length ++ ':' :: (s₂ ++ r₂)) :
    s₁ = s₂ ∧ r₁ = r₂ := by
  have ⟨hd, hrest⟩ := split_left_unique
    (natDigits_not_mem _ ':' (by decide)) (natDigits_not_mem _ ':' (by decide)) h
  exact List.append_inj hrest (natDigits_inj hd)

/-! ### 2. Synthetic `NodeID` Injectivity & Cross-Form Disjointness (`synth_id.go`) -/

def adhocPrefix : List Char := "adhoc-".toList
def preFixAdHocPort (host : List Char) (port : Nat) : List Char :=
  adhocPrefix ++ host ++ '-' :: natDigits port
def preFixAdHocUser (user host : List Char) (port : Nat) : List Char :=
  adhocPrefix ++ user ++ '-' :: host ++ '-' :: natDigits port

/-- Pre-fix falsification witness: `a-b@c.example.com:22`, `a@b-c.example.com:22`, and
    `a-b-c.example.com:22` all collapse to `"adhoc-a-b-c.example.com-22"`. -/
theorem counterexample_prefix_synth_id_collision :
    preFixAdHocUser "a-b".toList "c.example.com".toList 22 =
      preFixAdHocUser "a".toList "b-c.example.com".toList 22 ∧
    preFixAdHocUser "a".toList "b-c.example.com".toList 22 =
      preFixAdHocPort "a-b-c.example.com".toList 22 := by
  constructor <;> simp [preFixAdHocUser, preFixAdHocPort, adhocPrefix]

def encodePortPreimage (host : List Char) (port : Nat) : List Char :=
  'p' :: ':' :: (natDigits host.length ++ ':' :: (host ++ ':' :: natDigits port))
def encodeUserPreimage (user host : List Char) (port : Nat) : List Char :=
  'u' :: ':' :: (natDigits user.length ++ ':' :: (user ++ ':' ::
    (natDigits host.length ++ ':' :: (host ++ ':' :: natDigits port))))

theorem encodePortPreimage_inj {h₁ h₂ : List Char} {p₁ p₂ : Nat}
    (heq : encodePortPreimage h₁ p₁ = encodePortPreimage h₂ p₂) : h₁ = h₂ ∧ p₁ = p₂ := by
  unfold encodePortPreimage at heq; injection heq with _ heq; injection heq with _ heq
  have ⟨hh, hr⟩ := len_prefixed_inj heq; injection hr with _ hp; exact ⟨hh, natDigits_inj hp⟩

theorem encodeUserPreimage_inj {u₁ u₂ h₁ h₂ : List Char} {p₁ p₂ : Nat}
    (heq : encodeUserPreimage u₁ h₁ p₁ = encodeUserPreimage u₂ h₂ p₂) :
    u₁ = u₂ ∧ h₁ = h₂ ∧ p₁ = p₂ := by
  unfold encodeUserPreimage at heq; injection heq with _ heq; injection heq with _ heq
  have ⟨hu, hr₁⟩ := len_prefixed_inj heq; injection hr₁ with _ hr₂
  have ⟨hh, hr₃⟩ := len_prefixed_inj hr₂; injection hr₃ with _ hp
  exact ⟨hu, hh, natDigits_inj hp⟩

theorem encodePort_ne_encodeUser (u h₁ h₂ : List Char) (p₁ p₂ : Nat) :
    encodePortPreimage h₁ p₁ ≠ encodeUserPreimage u h₂ p₂ := by
  unfold encodePortPreimage encodeUserPreimage; intro h; injection h with hc; cases hc

def postFixRawPass (rawID : List Char) : List Char := rawID
def postFixPortUnhashed (host : List Char) (port : Nat) : List Char :=
  adhocPrefix ++ host ++ '-' :: natDigits port
def postFixPortHashed (H : List Char → List Char) (sanHost host : List Char) (port : Nat) : List Char :=
  adhocPrefix ++ sanHost ++ '-' :: natDigits port ++ '-' :: 'p' :: H (encodePortPreimage host port)
def postFixUserHashed (H : List Char → List Char) (sanUser sanHost user host : List Char) (port : Nat) : List Char :=
  adhocPrefix ++ sanUser ++ '-' :: sanHost ++ '-' :: natDigits port ++ '-' :: 'u' :: H (encodeUserPreimage user host port)

theorem postFixPortUnhashed_inj {h₁ h₂ : List Char} {p₁ p₂ : Nat}
    (heq : postFixPortUnhashed h₁ p₁ = postFixPortUnhashed h₂ p₂) : h₁ = h₂ ∧ p₁ = p₂ := by
  unfold postFixPortUnhashed at heq
  have ⟨ha, hb⟩ := split_right_unique
    (natDigits_not_mem _ '-' (by decide)) (natDigits_not_mem _ '-' (by decide)) heq
  exact ⟨List.append_cancel_left ha, natDigits_inj hb⟩

theorem postFixPortHashed_inj {H : List Char → List Char}
    (hNoDash : ∀ x, '-' ∉ H x) (hInj : Function.Injective H)
    {s₁ s₂ h₁ h₂ : List Char} {p₁ p₂ : Nat}
    (heq : postFixPortHashed H s₁ h₁ p₁ = postFixPortHashed H s₂ h₂ p₂) : h₁ = h₂ ∧ p₁ = p₂ := by
  unfold postFixPortHashed at heq
  have ⟨_, hb⟩ := split_right_unique (by simp [hNoDash]) (by simp [hNoDash]) heq
  injection hb with _ hhash; exact encodePortPreimage_inj (hInj hhash)

theorem postFixUserHashed_inj {H : List Char → List Char}
    (hNoDash : ∀ x, '-' ∉ H x) (hInj : Function.Injective H)
    {su₁ su₂ sh₁ sh₂ u₁ u₂ h₁ h₂ : List Char} {p₁ p₂ : Nat}
    (heq : postFixUserHashed H su₁ sh₁ u₁ h₁ p₁ = postFixUserHashed H su₂ sh₂ u₂ h₂ p₂) :
    u₁ = u₂ ∧ h₁ = h₂ ∧ p₁ = p₂ := by
  unfold postFixUserHashed at heq
  have ⟨_, hb⟩ := split_right_unique (by simp [hNoDash]) (by simp [hNoDash]) heq
  injection hb with _ hhash; exact encodeUserPreimage_inj (hInj hhash)

theorem postFix_forms_pairwise_disjoint {H : List Char → List Char}
    (hNoDash : ∀ x, '-' ∉ H x) (raw su sh u h₁ h₂ : List Char) (p₁ p₂ : Nat)
    (hNoPfx : ∀ rest, raw ≠ adhocPrefix ++ rest) :
    postFixRawPass raw ≠ postFixPortUnhashed h₁ p₁ ∧
    postFixRawPass raw ≠ postFixPortHashed H sh h₁ p₁ ∧
    postFixRawPass raw ≠ postFixUserHashed H su sh u h₁ p₁ ∧
    postFixPortUnhashed h₁ p₁ ≠ postFixPortHashed H sh h₂ p₂ ∧
    postFixPortUnhashed h₁ p₁ ≠ postFixUserHashed H su sh u h₂ p₂ ∧
    postFixPortHashed H sh h₁ p₁ ≠ postFixUserHashed H su sh u h₂ p₂ := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro heq; exact hNoPfx _ (by simpa [postFixRawPass, postFixPortUnhashed, List.append_assoc] using heq)
  · intro heq; exact hNoPfx _ (by simpa [postFixRawPass, postFixPortHashed, List.append_assoc] using heq)
  · intro heq; exact hNoPfx _ (by simpa [postFixRawPass, postFixUserHashed, List.append_assoc] using heq)
  · intro heq; unfold postFixPortUnhashed postFixPortHashed at heq
    have ⟨_, hb⟩ := split_right_unique (natDigits_not_mem _ '-' (by decide)) (by simp [hNoDash]) heq
    exact natDigits_not_mem p₁ 'p' (by decide) (hb ▸ List.mem_cons_self)
  · intro heq; unfold postFixPortUnhashed postFixUserHashed at heq
    have ⟨_, hb⟩ := split_right_unique (natDigits_not_mem _ '-' (by decide)) (by simp [hNoDash]) heq
    exact natDigits_not_mem p₁ 'u' (by decide) (hb ▸ List.mem_cons_self)
  · intro heq; unfold postFixPortHashed postFixUserHashed at heq
    have ⟨_, hb⟩ := split_right_unique (by simp [hNoDash]) (by simp [hNoDash]) heq
    injection hb with hc; cases hc

/-! ### 3. Exclusion Monotonicity (`selection.go`) -/

structure Cand where
  user : String
  host : String
  port : Nat
  deriving DecidableEq, Repr

def usersOnBase (cs : List Cand) (host : String) (port : Nat) : List String :=
  (cs.filter fun c => c.host == host && c.port == port).map (·.user) |>.eraseDups
def assignSlot (statsCands : List Cand) (c : Cand) : String :=
  if (usersOnBase statsCands c.host c.port).length > 1 then s!"adhoc-{c.user}-{c.host}-{c.port}-u" else c.host
def preFixResolve (cs : List Cand) (excl : Cand → Bool) : List String :=
  (cs.filter (fun c => !excl c)).map (assignSlot cs)
def postFixResolve (cs : List Cand) (excl : Cand → Bool) : List String :=
  let surviving := cs.filter (fun c => !excl c); surviving.map (assignSlot surviving)

theorem counterexample_prefix_non_monotonic :
    let a : Cand := ⟨"alice", "app", 22⟩; let b : Cand := ⟨"bob", "app", 22⟩
    preFixResolve [a, b] (fun c => c == b) ≠ preFixResolve [a] (fun _ => false) := by decide

theorem postFixResolve_exclusion_monotonic (A B : List Cand) (excl : Cand → Bool)
    (hKeepA : ∀ a ∈ A, excl a = false) (hDropB : ∀ b ∈ B, excl b = true) :
    postFixResolve (A ++ B) excl = postFixResolve A (fun _ => false) := by
  unfold postFixResolve
  have hFiltA : A.filter (fun c => !excl c) = A := List.filter_eq_self.mpr (fun a ha => by simp [hKeepA a ha])
  have hFiltB : B.filter (fun c => !excl c) = [] := List.filter_eq_nil_iff.mpr (fun b hb => by simp [hDropB b hb])
  have hId : A.filter (fun _ => true) = A := List.filter_eq_self.mpr (fun _ _ => rfl)
  simp [List.filter_append, hFiltA, hFiltB, hId]

/-! ### 4. Static-vs-Effective Exclusion Parity (`exclude.go`, `explicit_filter.go`) -/

structure ManagedNodeStatic where
  nodeID     : String
  aliases    : List String
  staticUser : String
  staticPort : Nat
  deriving DecidableEq, Repr
structure EffectiveSummary where
  nodeID  : String
  aliases : List String
  effUser : String
  effPort : Nat
  deriving DecidableEq, Repr
structure EndpointRule where
  target : String
  user   : Option String
  port   : Option Nat
  deriving DecidableEq, Repr

def nameMatches (nodeID : String) (aliases : List String) (target : String) : Bool :=
  nodeID == target || aliases.contains target
def optMatch {α : Type} [BEq α] : Option α → α → Bool | none, _ => true | some w, got => w == got
def staticNodeMatchesRule (n : ManagedNodeStatic) (r : EndpointRule) : Bool :=
  optMatch r.user n.staticUser && optMatch r.port n.staticPort && nameMatches n.nodeID n.aliases r.target
def effSummaryMatchesRule (s : EffectiveSummary) (r : EndpointRule) : Bool :=
  optMatch r.user s.effUser && optMatch r.port s.effPort && nameMatches s.nodeID s.aliases r.target
def preFixSelectionExcludes (n : ManagedNodeStatic) (s : EffectiveSummary) (r : EndpointRule) : Bool :=
  staticNodeMatchesRule n r || effSummaryMatchesRule s r
def filterExplicitExcludes (s : EffectiveSummary) (r : EndpointRule) : Bool := effSummaryMatchesRule s r
def unconditionalPreSkip (n : ManagedNodeStatic) (r : EndpointRule) : Bool :=
  r.user.isNone && r.port.isNone && nameMatches n.nodeID n.aliases r.target
def postFixSelectionExcludes (n : ManagedNodeStatic) (s : EffectiveSummary) (r : EndpointRule) : Bool :=
  unconditionalPreSkip n r || effSummaryMatchesRule s r

theorem counterexample_prefix_static_effective_mismatch :
    let n : ManagedNodeStatic := ⟨"web1", ["w1"], "ubuntu", 22⟩
    let s : EffectiveSummary := ⟨"web1", ["w1"], "root", 22⟩
    let r : EndpointRule := ⟨"web1", some "ubuntu", none⟩
    preFixSelectionExcludes n s r = true ∧ filterExplicitExcludes s r = false := ⟨by decide, by decide⟩

theorem postFix_selection_explicit_parity (n : ManagedNodeStatic) (s : EffectiveSummary)
    (r : EndpointRule) (hMeta : s.nodeID = n.nodeID ∧ s.aliases = n.aliases) :
    postFixSelectionExcludes n s r = filterExplicitExcludes s r := by
  unfold postFixSelectionExcludes filterExplicitExcludes unconditionalPreSkip effSummaryMatchesRule
  rcases hMeta with ⟨hid, hal⟩; cases hrU : r.user <;> cases hrP : r.port <;> simp [optMatch, hid, hal]

/-! ### 5. User-Scoped Glob Soundness & `RawInput` Leak (`exclude.go`) -/

def anySuffix (f : List Char → Bool) : List Char → Bool
  | [] => f []
  | c :: cs => f (c :: cs) || anySuffix f cs
def matchGlob : List Char → List Char → Bool
  | [], [] => true
  | '*' :: ps, s => anySuffix (matchGlob ps) s
  | '?' :: ps, _ :: ts => matchGlob ps ts
  | p :: ps, c :: ts => (p == c) && matchGlob ps ts
  | _, _ => false
def splitUserHostGlob (g : List Char) : Option (List Char × List Char) :=
  match g.splitOn '@' with
  | [u, h] => if !u.isEmpty && !h.isEmpty then some (u, h) else none
  | _ => none
def anyNameMatches (g : List Char) (names : List (List Char)) : Bool := names.any (matchGlob g)

def preFixMatchGlobUser (g effUser rawInput : List Char) (names : List (List Char)) : Bool :=
  let allNames := rawInput :: names
  match splitUserHostGlob g with
  | some (ug, hg) =>
      if !effUser.isEmpty && matchGlob ug effUser && anyNameMatches hg allNames then true
      else anyNameMatches g allNames
  | none => anyNameMatches g allNames

def postFixMatchGlobUser (g effUser : List Char) (names : List (List Char)) : Bool :=
  match splitUserHostGlob g with
  | some (ug, hg) => !effUser.isEmpty && matchGlob ug effUser && anyNameMatches hg names
  | none => anyNameMatches g names

theorem counterexample_prefix_rawinput_glob_leak :
    preFixMatchGlobUser "root@web*".toList "admin".toList "root@web1".toList ["web1".toList] = true ∧
    postFixMatchGlobUser "root@web*".toList "admin".toList ["web1".toList] = false ∧
    preFixMatchGlobUser "root*".toList "admin".toList "root@web1".toList ["web1".toList] = true ∧
    postFixMatchGlobUser "root*".toList "admin".toList ["web1".toList] = false :=
  ⟨by decide, by decide, by decide, by decide⟩

theorem postFix_user_glob_sound (g ug hg effUser : List Char) (names : List (List Char))
    (hSplit : splitUserHostGlob g = some (ug, hg)) :
    postFixMatchGlobUser g effUser names = true ↔
      (effUser ≠ [] ∧ matchGlob ug effUser = true ∧ ∃ n ∈ names, matchGlob hg n = true) := by
  unfold postFixMatchGlobUser anyNameMatches; rw [hSplit]
  simp [List.any_eq_true, Bool.and_eq_true, and_assoc]

/-! ### 6. Invalid Bracketed IPv6 / Port Fail-Closed Rejection (`exclude.go`) -/

def extractHostPart (expr : List Char) : List Char :=
  match splitUserHostGlob expr with | some (_, h) => h | none => expr
def splitBracket : List Char → Option (List Char × List Char)
  | '[' :: rest => match rest.span (· != ']') with | (inner, ']' :: after) => some (inner, after) | _ => none
  | _ => none
def isMalformedBracketedAddr (expr : List Char) : Bool :=
  match splitBracket (extractHostPart expr) with
  | some (inner, after) => inner.contains ':' || (after.head? == some ':') || (after.isEmpty && inner.contains '.')
  | none => false
def preFixAcceptFallbackGlob (parseOK validateGlobOK : Bool) (expr : List Char) : Bool :=
  parseOK || (expr.contains '[' && validateGlobOK)
def postFixAcceptFallbackGlob (parseOK validateGlobOK : Bool) (expr : List Char) : Bool :=
  parseOK || (expr.contains '[' && !isMalformedBracketedAddr expr && validateGlobOK)

theorem counterexample_prefix_malformed_bracketed_ipv6 :
    preFixAcceptFallbackGlob false true "[::1]:99999".toList = true ∧
    postFixAcceptFallbackGlob false true "[::1]:99999".toList = false ∧
    preFixAcceptFallbackGlob false true "[::gggg]".toList = true ∧
    postFixAcceptFallbackGlob false true "[::gggg]".toList = false ∧
    postFixAcceptFallbackGlob false true "root@[::1]:99999".toList = false ∧
    postFixAcceptFallbackGlob false true "[127.0.0.1]:22".toList = false ∧
    postFixAcceptFallbackGlob false true "web-[12]".toList = true ∧
    postFixAcceptFallbackGlob false true "root@web-[12]".toList = true :=
  ⟨by decide, by decide, by decide, by decide, by decide, by decide, by decide, by decide⟩

theorem postFix_malformed_bracketed_fail_closed (expr inner after : List Char) (vGlob : Bool)
    (hBr : splitBracket (extractHostPart expr) = some (inner, after))
    (hBad : inner.contains ':' = true ∨ after.head? = some ':' ∨
            (after.isEmpty = true ∧ inner.contains '.' = true)) :
    postFixAcceptFallbackGlob false vGlob expr = false := by
  unfold postFixAcceptFallbackGlob isMalformedBracketedAddr; rw [hBr]; dsimp only
  rcases hBad with h | h | ⟨he, hd⟩
  · rw [h]; simp
  · rw [h]; simp
  · rw [he, hd]; simp

/-! ### 7. `DNSBudget` Error Preservation & Negative-Elapsed Clamp (`dns_budget.go`) -/

inductive CallErr where | ok | nonCtx | ctxCanceled | ctxDeadline deriving DecidableEq, Repr
def isCtxCallErr : CallErr → Bool | .ctxCanceled | .ctxDeadline => true | _ => false
def preFixClassifyDNSErr (callErr : CallErr) (timedOut : Bool) (parentErr : Option CallErr) : CallErr :=
  match parentErr with
  | some pe => pe
  | none => if callErr != .ok && timedOut then .ctxDeadline else callErr
def postFixClassifyDNSErr (callErr : CallErr) (timedOut : Bool) (parentErr : Option CallErr) : CallErr :=
  if callErr != .ok && !isCtxCallErr callErr then callErr
  else match parentErr with
  | some pe => pe
  | none => if isCtxCallErr callErr && timedOut then .ctxDeadline else callErr

theorem counterexample_prefix_dns_error_misattribution :
    preFixClassifyDNSErr .nonCtx true none = .ctxDeadline ∧
    postFixClassifyDNSErr .nonCtx true none = .nonCtx := ⟨by decide, by decide⟩
theorem postFix_dns_preserves_non_ctx_err (timedOut : Bool) (parentErr : Option CallErr) :
    postFixClassifyDNSErr .nonCtx timedOut parentErr = .nonCtx := rfl
theorem postFix_dns_maps_budget_timeout :
    postFixClassifyDNSErr .ctxCanceled true none = .ctxDeadline ∧
    postFixClassifyDNSErr .ctxDeadline true none = .ctxDeadline ∧
    ∀ pe, postFixClassifyDNSErr .ctxCanceled true (some pe) = pe := ⟨rfl, rfl, fun _ => rfl⟩

def preFixRemaining (total elapsed : Int) : Int := total - elapsed
def postFixRemaining (total elapsed : Int) : Int := total - max 0 elapsed
theorem counterexample_prefix_negative_elapsed :
    preFixRemaining 5000 (-10000) > 5000 ∧ postFixRemaining 5000 (-10000) = 5000 := ⟨by decide, by decide⟩
theorem postFix_remaining_bounded (total elapsed : Int) :
    postFixRemaining total elapsed ≤ total := by unfold postFixRemaining; omega

end XOps.Resolver

/-! ### 8. Axiom Cleanliness Audit -/
#print axioms XOps.Resolver.counterexample_prefix_synth_id_collision
#print axioms XOps.Resolver.encodePortPreimage_inj
#print axioms XOps.Resolver.encodeUserPreimage_inj
#print axioms XOps.Resolver.encodePort_ne_encodeUser
#print axioms XOps.Resolver.postFixPortUnhashed_inj
#print axioms XOps.Resolver.postFixPortHashed_inj
#print axioms XOps.Resolver.postFixUserHashed_inj
#print axioms XOps.Resolver.postFix_forms_pairwise_disjoint
#print axioms XOps.Resolver.counterexample_prefix_non_monotonic
#print axioms XOps.Resolver.postFixResolve_exclusion_monotonic
#print axioms XOps.Resolver.counterexample_prefix_static_effective_mismatch
#print axioms XOps.Resolver.postFix_selection_explicit_parity
#print axioms XOps.Resolver.counterexample_prefix_rawinput_glob_leak
#print axioms XOps.Resolver.postFix_user_glob_sound
#print axioms XOps.Resolver.counterexample_prefix_malformed_bracketed_ipv6
#print axioms XOps.Resolver.postFix_malformed_bracketed_fail_closed
#print axioms XOps.Resolver.counterexample_prefix_dns_error_misattribution
#print axioms XOps.Resolver.postFix_dns_preserves_non_ctx_err
#print axioms XOps.Resolver.postFix_dns_maps_budget_timeout
#print axioms XOps.Resolver.counterexample_prefix_negative_elapsed
#print axioms XOps.Resolver.postFix_remaining_bounded
