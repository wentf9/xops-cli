/-!
  specs/lean/NetAddr.lean
  Standalone Lean 4 formal falsification & soundness spec for XOps v2
  `core/domain/netaddr` and repo-wide ASCII-folding hostname/origin/scheme boundaries.
  Verify with: `lean specs/lean/NetAddr.lean`
-/

namespace XOps.NetAddr

/-! ### 1. ASCII / Unicode Case-Folding Primitives & Reference Semantics -/

/-- Strictly 7-bit ASCII code points (RFC 1123 / RFC 3986 / RFC 1035 boundary). -/
abbrev IsASCII (c : Char) : Prop := c.toNat < 128
def isASCIIBool (c : Char) : Bool := c.toNat < 128
def AllASCII (s : List Char) : Prop := ∀ c ∈ s, IsASCII c

def toLowerASCIIChar (c : Char) : Char :=
  if 65 ≤ c.toNat ∧ c.toNat ≤ 90 then Char.ofNat (c.toNat + 32) else c
def toLowerASCII (s : List Char) : List Char := s.map toLowerASCIIChar
def equalFoldASCII : List Char → List Char → Bool
  | [], [] => true
  | a :: as, b :: bs => (toLowerASCIIChar a == toLowerASCIIChar b) && equalFoldASCII as bs
  | _, _ => false

/-- Independent reference specification: `a` and `b` match up to ASCII `'A'..'Z'` ↔ `'a'..'z'` only. -/
def ASCIICaseCharEq (a b : Char) : Prop :=
  a = b ∨
  (65 ≤ a.toNat ∧ a.toNat ≤ 90 ∧ b.toNat = a.toNat + 32) ∨
  (65 ≤ b.toNat ∧ b.toNat ≤ 90 ∧ a.toNat = b.toNat + 32)

inductive RefASCIICaseEq : List Char → List Char → Prop where
  | nil : RefASCIICaseEq [] []
  | cons {a b : Char} {as bs : List Char} :
      ASCIICaseCharEq a b → RefASCIICaseEq as bs → RefASCIICaseEq (a :: as) (b :: bs)

/-! ### 2. Faithful Go Stdlib Unicode Case-Folding Model (Pre-Fix Behavior) -/

/-- Exact non-ASCII code points that Go's `strings.EqualFold` folds into ASCII (`U+017F`→`'s'`, `U+212A`→`'k'`). -/
def goEqualFoldKey (c : Char) : Char :=
  if c.toNat == 0x017F then 's'
  else if c.toNat == 0x212A then 'k'
  else toLowerASCIIChar c

def goStringsEqualFold : List Char → List Char → Bool
  | [], [] => true
  | a :: as, b :: bs => (goEqualFoldKey a == goEqualFoldKey b) && goStringsEqualFold as bs
  | _, _ => false

/-- Exact non-ASCII code points that Go's `strings.ToLower` folds into ASCII (`U+0130`→`'i'`, `U+212A`→`'k'`). -/
def goToLowerChar (c : Char) : Char :=
  if c.toNat == 0x0130 then 'i'
  else if c.toNat == 0x212A then 'k'
  else toLowerASCIIChar c

def goStringsToLower (s : List Char) : List Char := s.map goToLowerChar

/-- Faithful abstraction of `netaddr.HasForbiddenTextChar` (returns `false` on `'ſ'`, `'K'`, `'İ'`). -/
def hasForbiddenTextChar (s : List Char) : Bool :=
  s.any fun c =>
    let n := c.toNat
    n ≤ 0x20 || n == 0x7F || (0x80 ≤ n && n ≤ 0x9F) ||
    n == 0x00A0 || n == 0x200B || n == 0x2028 || n == 0x2029 || n == 0x202E || n == 0xFEFF

/-! ### 3. Loopback Bind Host, Origin Scheme, Allowlist & Canonical Addr Models -/

def isASCIIIPChar (c : Char) : Bool :=
  (48 ≤ c.toNat && c.toNat ≤ 57) || (97 ≤ c.toNat && c.toNat ≤ 102) ||
  (65 ≤ c.toNat && c.toNat ≤ 70) || c == '.' || c == ':' || c == '[' || c == ']'
def isLoopbackIPLiteral (host : List Char) : Bool :=
  !host.isEmpty && host.all isASCIIIPChar &&
  (host == "127.0.0.1".toList || host == "::1".toList || host == "[::1]".toList ||
   host == "::ffff:127.0.0.1".toList || host == "[::ffff:127.0.0.1]".toList)
def localhostChars : List Char := "localhost".toList
def httpsSchemeChars : List Char := "https".toList
def httpsPrefixChars : List Char := "https://".toList
def httpPrefixChars : List Char := "http://".toList

def preFixIsLoopbackBindHost (host : List Char) : Bool :=
  if host.isEmpty || hasForbiddenTextChar host then false
  else if goStringsEqualFold host localhostChars then true
  else isLoopbackIPLiteral host
def postFixIsLoopbackBindHost (host : List Char) : Bool :=
  if host.isEmpty || hasForbiddenTextChar host then false
  else if equalFoldASCII host localhostChars then true
  else isLoopbackIPLiteral host
def postFixValidateLoopbackBindHost (host : List Char) : Bool := postFixIsLoopbackBindHost host
def RefLoopbackHost (host : List Char) : Prop :=
  RefASCIICaseEq host localhostChars ∨ isLoopbackIPLiteral host = true
/-- Faithful pre-fix vs post-fix whole-token HTTPS scheme check (`updater/github.go`). -/
def preFixSchemeIsHTTPS (scheme : List Char) : Bool := goStringsEqualFold scheme httpsSchemeChars
def postFixSchemeIsHTTPS (scheme : List Char) : Bool := equalFoldASCII scheme httpsSchemeChars
/-- Post-fix `netaddr.cutHTTPOriginScheme` (`EqualFoldASCII` proves `origin_scheme_ascii` independent of UTF-8 byte lengths). -/
def postFixCutHTTPOriginScheme (raw : List Char) : Option (String × List Char) :=
  if raw.length ≥ 8 && equalFoldASCII (raw.take 8) httpsPrefixChars then some ("https", raw.drop 8)
  else if raw.length ≥ 7 && equalFoldASCII (raw.take 7) httpPrefixChars then some ("http", raw.drop 7)
  else none
def RefHTTPOriginScheme (pfx : List Char) (scheme : String) : Prop :=
  (scheme = "https" ∧ RefASCIICaseEq pfx httpsPrefixChars) ∨
  (scheme = "http" ∧ RefASCIICaseEq pfx httpPrefixChars)
def preFixAllowedMatch (allowed cand : List Char) : Bool := goStringsEqualFold allowed cand
def postFixAllowedMatch (allowed cand : List Char) : Bool := equalFoldASCII allowed cand
def preFixToLowerAllowlist (allowed cand : List Char) : Bool := goStringsToLower cand == allowed
def postFixToLowerAllowlist (allowed cand : List Char) : Bool := toLowerASCII cand == allowed
structure AddrModel where
  valid     : Bool
  is4       : Bool
  is4In6    : Bool
  hasZone   : Bool
  zoneValid : Bool
  deriving DecidableEq, Repr
def preFixCanonicalHostFromAddr (a : AddrModel) : Bool := a.valid && (!a.hasZone || a.zoneValid)
def postFixCanonicalHostFromAddr (a : AddrModel) : Bool :=
  a.valid && !(a.is4In6 && a.hasZone) && (!a.hasZone || a.zoneValid)

/-! ### 4. Pre-Fix Falsification Witnesses (Concrete Counterexamples) -/

def longS : Char := Char.ofNat 0x017F     -- 'ſ'
def kelvinK : Char := Char.ofNat 0x212A   -- 'K'
def dottedI : Char := Char.ofNat 0x0130   -- 'İ'
def evilLocalhost : List Char := ['l', 'o', 'c', 'a', 'l', 'h', 'o', longS, 't']
def evilHttpsScheme : List Char := ['h', 't', 't', 'p', longS]
def evilAllowedHostLongS : List Char := ['x', 'o', 'p', longS, '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e']
def evilAllowedHostKelvin : List Char := [kelvinK, '8', 's', '.', 'l', 'o', 'c', 'a', 'l']
def evilGitHubDottedI : List Char := ['g', dottedI, 't', 'h', 'u', 'b', '.', 'c', 'o', 'm']
def zoned4In6Loopback : AddrModel := ⟨true, false, true, true, true⟩

theorem counterexample_prefix_loopback_long_s :
    preFixIsLoopbackBindHost evilLocalhost = true ∧
    postFixIsLoopbackBindHost evilLocalhost = false ∧
    ¬ AllASCII evilLocalhost :=
  ⟨by decide, by decide, fun h => absurd (h longS (by decide)) (by decide)⟩

theorem counterexample_prefix_https_scheme_long_s :
    preFixSchemeIsHTTPS evilHttpsScheme = true ∧
    postFixSchemeIsHTTPS evilHttpsScheme = false ∧
    ¬ AllASCII evilHttpsScheme :=
  ⟨by decide, by decide, fun h => absurd (h longS (by decide)) (by decide)⟩

theorem counterexample_prefix_allowed_host_long_s :
    preFixAllowedMatch "xops.example".toList evilAllowedHostLongS = true ∧
    postFixAllowedMatch "xops.example".toList evilAllowedHostLongS = false ∧
    ¬ AllASCII evilAllowedHostLongS :=
  ⟨by decide, by decide, fun h => absurd (h longS (by decide)) (by decide)⟩

theorem counterexample_prefix_allowed_host_kelvin :
    preFixAllowedMatch "k8s.local".toList evilAllowedHostKelvin = true ∧
    postFixAllowedMatch "k8s.local".toList evilAllowedHostKelvin = false ∧
    ¬ AllASCII evilAllowedHostKelvin :=
  ⟨by decide, by decide, fun h => absurd (h kelvinK (by decide)) (by decide)⟩

theorem counterexample_prefix_updater_dotted_i :
    preFixToLowerAllowlist "github.com".toList evilGitHubDottedI = true ∧
    postFixToLowerAllowlist "github.com".toList evilGitHubDottedI = false ∧
    ¬ AllASCII evilGitHubDottedI :=
  ⟨by decide, by decide, fun h => absurd (h dottedI (by decide)) (by decide)⟩

theorem counterexample_prefix_zoned_4in6 :
    preFixCanonicalHostFromAddr zoned4In6Loopback = true ∧
    postFixCanonicalHostFromAddr zoned4In6Loopback = false :=
  ⟨by decide, by decide⟩

/-! ### 5. Post-Fix Unbounded Soundness Proofs (∀ inputs, 0 sorry) -/

private theorem char_eq_of_toNat_eq {a b : Char} (h : a.toNat = b.toNat) : a = b := by
  cases a; cases b
  simp only [Char.toNat] at h
  congr
  exact UInt32.toNat_inj.mp h

private theorem toLowerASCIIChar_toNat (c : Char) :
    (toLowerASCIIChar c).toNat =
      if 65 ≤ c.toNat ∧ c.toNat ≤ 90 then c.toNat + 32 else c.toNat := by
  unfold toLowerASCIIChar
  split
  · rename_i h
    unfold Char.ofNat
    split
    · simp only [Char.ofNatAux, Char.toNat, UInt32.toNat, BitVec.toNat_ofNatLT]
    · rename_i hinv; exact absurd (Or.inl (by omega) : (c.toNat + 32).isValidChar) hinv
  · rfl

theorem toLowerASCIIChar_preserves_nonASCII (c : Char) (h : ¬ IsASCII c) :
    toLowerASCIIChar c = c := by
  apply char_eq_of_toNat_eq; rw [toLowerASCIIChar_toNat]; split <;> omega

theorem toLowerASCIIChar_isASCII_iff (c : Char) :
    IsASCII (toLowerASCIIChar c) ↔ IsASCII c := by
  simp only [IsASCII, toLowerASCIIChar_toNat]; split <;> omega

theorem toLowerASCIIChar_idempotent (c : Char) :
    toLowerASCIIChar (toLowerASCIIChar c) = toLowerASCIIChar c := by
  apply char_eq_of_toNat_eq
  rw [toLowerASCIIChar_toNat, toLowerASCIIChar_toNat]
  split
  · split <;> omega
  · rfl

theorem toLowerASCIIChar_eq_iff_ref (a b : Char) :
    toLowerASCIIChar a = toLowerASCIIChar b ↔ ASCIICaseCharEq a b := by
  constructor
  · intro h
    have hn := congrArg Char.toNat h
    rw [toLowerASCIIChar_toNat, toLowerASCIIChar_toNat] at hn
    unfold ASCIICaseCharEq
    split at hn <;> split at hn
    · exact Or.inl (char_eq_of_toNat_eq (by omega))
    · rename_i ha _; exact Or.inr (Or.inl ⟨ha.1, ha.2, by omega⟩)
    · rename_i _ hb; exact Or.inr (Or.inr ⟨hb.1, hb.2, by omega⟩)
    · exact Or.inl (char_eq_of_toNat_eq hn)
  · intro h
    apply char_eq_of_toNat_eq; rw [toLowerASCIIChar_toNat, toLowerASCIIChar_toNat]
    rcases h with rfl | ⟨h1, h2, h3⟩ | ⟨h1, h2, h3⟩
    · rfl
    · split <;> split <;> omega
    · split <;> split <;> omega

theorem toLowerASCII_idempotent (s : List Char) :
    toLowerASCII (toLowerASCII s) = toLowerASCII s := by
  unfold toLowerASCII; rw [List.map_map]
  have hfn : (toLowerASCIIChar ∘ toLowerASCIIChar) = toLowerASCIIChar :=
    funext toLowerASCIIChar_idempotent
  rw [hfn]

theorem equalFoldASCII_iff_toLowerASCII (a b : List Char) :
    equalFoldASCII a b = true ↔ toLowerASCII a = toLowerASCII b := by
  induction a generalizing b with
  | nil => cases b <;> simp [equalFoldASCII, toLowerASCII]
  | cons x xs ih => cases b <;> simp [equalFoldASCII, toLowerASCII, ih]

theorem equalFoldASCII_iff_ref (a b : List Char) :
    equalFoldASCII a b = true ↔ RefASCIICaseEq a b := by
  induction a generalizing b with
  | nil =>
    cases b with
    | nil => exact ⟨fun _ => .nil, fun _ => rfl⟩
    | cons _ _ => exact ⟨fun h => by simp [equalFoldASCII] at h, fun h => nomatch h⟩
  | cons x xs ih =>
    cases b with
    | nil => exact ⟨fun h => by simp [equalFoldASCII] at h, fun h => nomatch h⟩
    | cons y ys =>
      constructor
      · intro h; simp [equalFoldASCII] at h
        exact .cons ((toLowerASCIIChar_eq_iff_ref x y).mp h.1) ((ih ys).mp h.2)
      · intro h; cases h with
        | cons hxy hrest =>
          simp [equalFoldASCII, (toLowerASCIIChar_eq_iff_ref x y).mpr hxy, (ih ys).mpr hrest]

theorem equalFoldASCII_ascii_preserved (a b : List Char) (hb : AllASCII b)
    (heq : equalFoldASCII a b = true) : AllASCII a := by
  have hlow := (equalFoldASCII_iff_toLowerASCII a b).mp heq
  intro c hc
  have hmem : toLowerASCIIChar c ∈ toLowerASCII a := List.mem_map.mpr ⟨c, hc, rfl⟩
  rw [hlow] at hmem
  rcases List.mem_map.mp hmem with ⟨d, hd, hcd⟩
  have hdAscii := (toLowerASCIIChar_isASCII_iff d).mpr (hb d hd)
  rw [hcd] at hdAscii
  exact (toLowerASCIIChar_isASCII_iff c).mp hdAscii

theorem toLowerASCII_ascii_target_implies_ascii_input (s t : List Char) (ht : AllASCII t)
    (h : toLowerASCII s = t) : AllASCII s := by
  intro c hc
  have hmem : toLowerASCIIChar c ∈ t := by rw [← h]; exact List.mem_map.mpr ⟨c, hc, rfl⟩
  exact (toLowerASCIIChar_isASCII_iff c).mp (ht _ hmem)

private theorem isASCIIIPChar_implies_IsASCII (c : Char) (h : isASCIIIPChar c = true) : IsASCII c := by
  unfold isASCIIIPChar at h
  simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
  rcases h with ((((((h | h) | h) | rfl) | rfl) | rfl) | rfl) <;> first | omega | decide

private theorem allASCII_of_all_bool {s : List Char} (h : s.all isASCIIBool = true) : AllASCII s :=
  fun c hc => by simpa [isASCIIBool, IsASCII] using List.all_eq_true.mp h c hc

theorem loopback_bind_host_ascii (h : List Char)
    (hok : postFixIsLoopbackBindHost h = true) : AllASCII h := by
  unfold postFixIsLoopbackBindHost at hok
  split at hok
  · cases hok
  · split at hok
    · rename_i heq
      exact equalFoldASCII_ascii_preserved h localhostChars (allASCII_of_all_bool (by decide)) heq
    · unfold isLoopbackIPLiteral at hok; simp only [Bool.and_eq_true] at hok
      exact fun c hc => isASCIIIPChar_implies_IsASCII c (List.all_eq_true.mp hok.1.2 c hc)

theorem loopback_bind_host_sound (h : List Char)
    (hok : postFixIsLoopbackBindHost h = true) : RefLoopbackHost h := by
  unfold postFixIsLoopbackBindHost at hok
  split at hok
  · cases hok
  · split at hok
    · rename_i heq; exact Or.inl ((equalFoldASCII_iff_ref h localhostChars).mp heq)
    · exact Or.inr hok

theorem validate_iff_is_loopback (h : List Char) :
    postFixValidateLoopbackBindHost h = true ↔ postFixIsLoopbackBindHost h = true := Iff.rfl

theorem https_scheme_ascii (s : List Char)
    (hok : postFixSchemeIsHTTPS s = true) :
    AllASCII s ∧ RefASCIICaseEq s httpsSchemeChars :=
  ⟨equalFoldASCII_ascii_preserved s httpsSchemeChars (allASCII_of_all_bool (by decide)) hok,
   (equalFoldASCII_iff_ref s httpsSchemeChars).mp hok⟩

theorem origin_scheme_ascii (raw : List Char) (scheme : String) (rest : List Char)
    (hok : postFixCutHTTPOriginScheme raw = some (scheme, rest)) :
    ∃ pfx, raw = pfx ++ rest ∧ AllASCII pfx ∧ RefHTTPOriginScheme pfx scheme := by
  unfold postFixCutHTTPOriginScheme at hok
  split at hok
  · rename_i hc; simp only [Bool.and_eq_true, decide_eq_true_eq] at hc; cases hok
    exact ⟨raw.take 8, (List.take_append_drop 8 raw).symm,
      equalFoldASCII_ascii_preserved _ _ (allASCII_of_all_bool (by decide)) hc.2,
      Or.inl ⟨rfl, (equalFoldASCII_iff_ref _ _).mp hc.2⟩⟩
  · split at hok
    · rename_i hc; simp only [Bool.and_eq_true, decide_eq_true_eq] at hc; cases hok
      exact ⟨raw.take 7, (List.take_append_drop 7 raw).symm,
        equalFoldASCII_ascii_preserved _ _ (allASCII_of_all_bool (by decide)) hc.2,
        Or.inr ⟨rfl, (equalFoldASCII_iff_ref _ _).mp hc.2⟩⟩
    · cases hok

theorem allowed_host_ascii_closed (allowed cand : List Char) (hallow : AllASCII allowed)
    (hok : postFixAllowedMatch allowed cand = true) : AllASCII cand := by
  have hsym := (equalFoldASCII_iff_toLowerASCII cand allowed).mpr
    ((equalFoldASCII_iff_toLowerASCII allowed cand).mp hok).symm
  exact equalFoldASCII_ascii_preserved cand allowed hallow hsym

theorem tolower_allowlist_ascii_closed (allowed cand : List Char) (hallow : AllASCII allowed)
    (hok : postFixToLowerAllowlist allowed cand = true) : AllASCII cand :=
  toLowerASCII_ascii_target_implies_ascii_input cand allowed hallow (beq_iff_eq.mp hok)

theorem canonical_host_addr_no_zoned_4in6 (a : AddrModel)
    (hok : postFixCanonicalHostFromAddr a = true) :
    ¬ (a.is4In6 = true ∧ a.hasZone = true) := by
  unfold postFixCanonicalHostFromAddr at hok; rintro ⟨h4, hz⟩; simp [h4, hz] at hok

end XOps.NetAddr

/-! ### 6. Axiom Cleanliness Audit -/
#print axioms XOps.NetAddr.counterexample_prefix_loopback_long_s
#print axioms XOps.NetAddr.counterexample_prefix_https_scheme_long_s
#print axioms XOps.NetAddr.counterexample_prefix_allowed_host_long_s
#print axioms XOps.NetAddr.counterexample_prefix_allowed_host_kelvin
#print axioms XOps.NetAddr.counterexample_prefix_updater_dotted_i
#print axioms XOps.NetAddr.counterexample_prefix_zoned_4in6
#print axioms XOps.NetAddr.loopback_bind_host_ascii
#print axioms XOps.NetAddr.loopback_bind_host_sound
#print axioms XOps.NetAddr.validate_iff_is_loopback
#print axioms XOps.NetAddr.https_scheme_ascii
#print axioms XOps.NetAddr.origin_scheme_ascii
#print axioms XOps.NetAddr.allowed_host_ascii_closed
#print axioms XOps.NetAddr.tolower_allowlist_ascii_closed
#print axioms XOps.NetAddr.canonical_host_addr_no_zoned_4in6
