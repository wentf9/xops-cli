/-!
  specs/lean/PrivFraming.lean
  Standalone Lean 4 formal falsification & soundness spec for XOps v2
  `core/internal/sshnet/priv`: UTF-8 byte-preserving prompt matching, sentinel
  non-self-containment, bounded scanner pending window, and ANSI-first fixed-point
  diagnostic sanitization. Verify with: `lean specs/lean/PrivFraming.lean`
-/
namespace XOps.PrivFraming

/-! ### 0. Shared Sublist & Leftmost-Index Primitives -/
def ContainsSublist {α : Type} (needle hay : List α) : Prop := ∃ pre suf, hay = pre ++ needle ++ suf
def indexListAux {α : Type} [BEq α] (needle : List α) : Nat → List α → Option Nat
  | _, [] => none
  | idx, xs@(_ :: tl) => if needle.isPrefixOf xs then some idx else indexListAux needle (idx + 1) tl
def indexList {α : Type} [BEq α] (hay needle : List α) : Option Nat := if needle.isEmpty then none else indexListAux needle 0 hay
private theorem isPrefixOf_iff_take {α : Type} [BEq α] [LawfulBEq α] (p s : List α) :
    p.isPrefixOf s = true ↔ p.length ≤ s.length ∧ s.take p.length = p := by
  induction p generalizing s with
  | nil => simp [List.isPrefixOf]
  | cons a as ih => cases s with | nil => simp [List.isPrefixOf] | cons b bs =>
    simp only [List.isPrefixOf, Bool.and_eq_true, beq_iff_eq, List.length_cons, List.take_succ_cons, List.cons.injEq]
    exact ⟨fun ⟨h1, h2⟩ => by rcases (ih bs).mp h2 with ⟨hl, ht⟩; exact ⟨Nat.succ_le_succ hl, h1.symm, ht⟩, fun ⟨hl, h1, ht⟩ => ⟨h1.symm, (ih bs).mpr ⟨Nat.le_of_succ_le_succ hl, ht⟩⟩⟩
private theorem indexListAux_spec {α : Type} [BEq α] [LawfulBEq α]
    (needle : List α) (base : Nat) (xs : List α) (res : Nat) (h : indexListAux needle base xs = some res) :
    base ≤ res ∧ res - base + needle.length ≤ xs.length ∧ (xs.drop (res - base)).take needle.length = needle := by
  induction xs generalizing base with
  | nil => simp [indexListAux] at h
  | cons x tl ih =>
    unfold indexListAux at h; split at h
    · rename_i hp; cases h; rcases (isPrefixOf_iff_take needle (x :: tl)).mp hp with ⟨hl, ht⟩; exact ⟨Nat.le_refl _, by simpa using hl, by simpa using ht⟩
    · rcases ih (base + 1) h with ⟨hge, hl, ht⟩; exact ⟨by omega, by simp only [List.length_cons]; omega, by rw [show res - base = (res - (base + 1)) + 1 by omega, List.drop_succ_cons]; exact ht⟩
private theorem indexList_none_no_sublist {α : Type} [BEq α] [LawfulBEq α]
    (s tok : List α) (hne : tok ≠ []) (h : indexList s tok = none) : ¬ ContainsSublist tok s := by
  rintro ⟨pre, suf, rfl⟩
  have hex : ∀ base xs, ContainsSublist tok xs → ∃ i, indexListAux tok base xs = some i := by
    intro base xs hsub; induction xs generalizing base with
    | nil => rcases hsub with ⟨p, q, heq⟩; cases p <;> simp at heq; exact absurd heq.1 hne
    | cons x tl ih =>
      unfold indexListAux; split
      · exact ⟨base, rfl⟩
      · rename_i hnot; rcases hsub with ⟨p, q, heq⟩; cases p with
        | nil => simp only [List.nil_append] at heq; exact absurd ((isPrefixOf_iff_take tok (x :: tl)).mpr ⟨by rw [heq]; simp, by rw [heq, List.take_left]⟩) hnot
        | cons _ ps => simp only [List.cons_append] at heq; cases heq; exact ih (base + 1) ⟨ps, q, rfl⟩
  have hneB : tok.isEmpty = false := by cases tok <;> simp_all
  rcases hex 0 (pre ++ tok ++ suf) ⟨pre, suf, rfl⟩ with ⟨i, hi⟩; simp only [indexList, hneB, Bool.false_eq_true, ↓reduceIte] at h; rw [h] at hi; cases hi

/-! ### 1. UTF-8 Byte-Preserving Keyword Prompt Matching (`promptmatch.go`) -/
def asciiLowerByte (b : UInt8) : UInt8 := if 65 ≤ b.toNat ∧ b.toNat ≤ 90 then UInt8.ofNat (b.toNat + 32) else b
def toLowerASCIIBytes (bs : List UInt8) : List UInt8 := bs.map asciiLowerByte
def ASCIICaseByteEq (a b : UInt8) : Prop :=
  a = b ∨ (65 ≤ a.toNat ∧ a.toNat ≤ 90 ∧ b.toNat = a.toNat + 32) ∨ (65 ≤ b.toNat ∧ b.toNat ≤ 90 ∧ a.toNat = b.toNat + 32)
inductive RefASCIICaseBytesEq : List UInt8 → List UInt8 → Prop where
  | nil : RefASCIICaseBytesEq [] []
  | cons {a b : UInt8} {as bs : List UInt8} : ASCIICaseByteEq a b → RefASCIICaseBytesEq as bs → RefASCIICaseBytesEq (a :: as) (b :: bs)
/-- Faithful pre-fix Go `bytes.ToLower`: `Ⱥ` (`U+023A`, 2B→3B `ⱥ`), `İ` (`U+0130`, 2B→1B `i`), `K` (`U+212A`, 3B→1B `k`). -/
def goBytesToLower : List UInt8 → List UInt8
  | [] => []
  | 0xC8 :: 0xBA :: rest => 0xE2 :: 0xB1 :: 0xA5 :: goBytesToLower rest
  | 0xC4 :: 0xB0 :: rest => 0x69 :: goBytesToLower rest
  | 0xE2 :: 0x84 :: 0xAA :: rest => 0x6B :: goBytesToLower rest
  | b :: rest => asciiLowerByte b :: goBytesToLower rest
def matchKeywordUsing (lowerFn : List UInt8 → List UInt8) (data kw : List UInt8) : Option (Nat × Nat) :=
  match indexList (lowerFn data) (toLowerASCIIBytes kw) with
  | none => none
  | some idx => let e := idx + kw.length; some (idx, if data[e]? == some 0x20 then e + 1 else e)
def preFixMatchKeywordPrompt := matchKeywordUsing goBytesToLower
def postFixMatchKeywordPrompt := matchKeywordUsing toLowerASCIIBytes
def kwPasswordBytes : List UInt8 := [0x70, 0x61, 0x73, 0x73, 0x77, 0x6F, 0x72, 0x64, 0x3A]
def expandingAPassword : List UInt8 := [0xC8, 0xBA] ++ kwPasswordBytes
def dottedIPassword : List UInt8 := [0xC4, 0xB0] ++ kwPasswordBytes
def kelvin5Password : List UInt8 :=
  [0xE2, 0x84, 0xAA, 0xE2, 0x84, 0xAA, 0xE2, 0x84, 0xAA, 0xE2, 0x84, 0xAA, 0xE2, 0x84, 0xAA, 0x50, 0x61, 0x73, 0x73, 0x77, 0x6F, 0x72, 0x64, 0x3A, 0x20]
theorem counterexample_prefix_expanding_utf8_panic :
    preFixMatchKeywordPrompt expandingAPassword kwPasswordBytes = some (3, 12) ∧ 12 > expandingAPassword.length ∧
    postFixMatchKeywordPrompt expandingAPassword kwPasswordBytes = some (2, 11) := ⟨by decide, by decide, by decide⟩
theorem counterexample_prefix_dotted_i_offset_corrupt :
    preFixMatchKeywordPrompt dottedIPassword kwPasswordBytes = some (1, 10) ∧ postFixMatchKeywordPrompt dottedIPassword kwPasswordBytes = some (2, 11) := ⟨by decide, by decide⟩
theorem counterexample_prefix_kelvin_duplicate_prompt :
    preFixMatchKeywordPrompt kelvin5Password kwPasswordBytes = some (5, 14) ∧ (preFixMatchKeywordPrompt (kelvin5Password.drop 14) kwPasswordBytes).isSome = true ∧
    postFixMatchKeywordPrompt kelvin5Password kwPasswordBytes = some (15, 25) ∧ kelvin5Password.drop 25 = [] := ⟨by decide, by decide, by decide, by decide⟩
private theorem asciiLowerByte_toNat (b : UInt8) : (asciiLowerByte b).toNat = if 65 ≤ b.toNat ∧ b.toNat ≤ 90 then b.toNat + 32 else b.toNat := by
  unfold asciiLowerByte; split <;> first | (rename_i h; simp [UInt8.toNat_ofNat, Nat.mod_eq_of_lt (by omega : b.toNat + 32 < 256)]) | rfl
private theorem asciiLowerByte_eq_iff_ref (a b : UInt8) : asciiLowerByte a = asciiLowerByte b ↔ ASCIICaseByteEq a b := by
  constructor
  · intro h; have hn := congrArg UInt8.toNat h; rw [asciiLowerByte_toNat, asciiLowerByte_toNat] at hn; unfold ASCIICaseByteEq
    split at hn <;> split at hn
    · exact Or.inl (UInt8.toNat_inj.mp (by omega))
    · rename_i ha _; exact Or.inr (Or.inl ⟨ha.1, ha.2, by omega⟩)
    · rename_i _ hb; exact Or.inr (Or.inr ⟨hb.1, hb.2, by omega⟩)
    · exact Or.inl (UInt8.toNat_inj.mp hn)
  · intro h; apply UInt8.toNat_inj.mp; rw [asciiLowerByte_toNat, asciiLowerByte_toNat]
    rcases h with rfl | ⟨h1, h2, h3⟩ | ⟨h1, h2, h3⟩ <;> first | rfl | (split <;> split <;> omega)
private theorem toLowerASCIIBytes_eq_iff_ref (as bs : List UInt8) : toLowerASCIIBytes as = toLowerASCIIBytes bs ↔ RefASCIICaseBytesEq as bs := by
  induction as generalizing bs with
  | nil => cases bs with | nil => exact ⟨fun _ => .nil, fun _ => rfl⟩ | cons _ _ => exact ⟨fun h => by simp [toLowerASCIIBytes] at h, fun h => nomatch h⟩
  | cons a atail ih => cases bs with
    | nil => exact ⟨fun h => by simp [toLowerASCIIBytes] at h, fun h => nomatch h⟩
    | cons b btail =>
      exact ⟨fun h => by simp only [toLowerASCIIBytes, List.map_cons, List.cons.injEq] at h; exact .cons ((asciiLowerByte_eq_iff_ref a b).mp h.1) ((ih btail).mp h.2),
             fun h => by cases h with | cons hab hr => simp only [toLowerASCIIBytes, List.map_cons, List.cons.injEq]; exact ⟨(asciiLowerByte_eq_iff_ref a b).mpr hab, (ih btail).mpr hr⟩⟩
theorem prompt_match_byte_bounds (data kw : List UInt8) (s e : Nat) (h : postFixMatchKeywordPrompt data kw = some (s, e)) :
    s < e ∧ e ≤ data.length ∧ RefASCIICaseBytesEq ((data.drop s).take kw.length) kw := by
  unfold postFixMatchKeywordPrompt matchKeywordUsing at h; cases hfind : indexList (toLowerASCIIBytes data) (toLowerASCIIBytes kw) with
  | none => rw [hfind] at h; cases h
  | some idx =>
    rw [hfind] at h; unfold indexList at hfind; split at hfind
    · cases hfind
    · rename_i hne; have hkwPos : 0 < kw.length := by cases kw with | nil => simp [toLowerASCIIBytes] at hne | cons _ _ => simp
      rcases indexListAux_spec _ 0 _ idx hfind with ⟨_, hlen, htake⟩; simp only [Nat.sub_zero, toLowerASCIIBytes, List.length_map] at hlen htake
      have href : RefASCIICaseBytesEq ((data.drop idx).take kw.length) kw := (toLowerASCIIBytes_eq_iff_ref _ _).mp (by simpa [toLowerASCIIBytes, List.map_take, List.map_drop] using htake)
      cases h; split
      · rename_i hsp; have hlt : s + kw.length < data.length := by cases hg : data[s + kw.length]? with | none => simp [hg] at hsp | some _ => exact (List.getElem?_eq_some_iff.mp hg).1
        exact ⟨by omega, by omega, href⟩
      · exact ⟨by omega, by omega, href⟩

/-! ### 2. Sentinel Rendering Non-Self-Containment (`command.go`, `stream_cmd.go`) -/
def isLowerHexChar (c : Char) : Bool := (48 ≤ c.toNat && c.toNat ≤ 57) || (97 ≤ c.toNat && c.toNat ≤ 102)
def ValidNonce (hex : List Char) : Prop := hex ≠ [] ∧ ∀ c ∈ hex, isLowerHexChar c = true
inductive OuterDialect where | posix | fish | csh deriving DecidableEq, Repr
def quoteCharFor (d : OuterDialect) (c : Char) : List Char := match d with
  | .posix => if c == '\'' then ['\'', '\\', '\'', '\''] else [c]
  | .fish  => if c == '\'' then ['\\', '\''] else if c == '\\' then ['\\', '\\'] else [c]
  | .csh   => if c == '\'' then ['\'', '\\', '\'', '\''] else if c == '!' then ['\\', '!'] else if c == '\n' then ['\\', '\n'] else [c]
def quoteOuterBody (d : OuterDialect) (s : List Char) : List Char := '\'' :: s.flatMap (quoteCharFor d) ++ ['\'']
def shellReadyPfx : List Char := "[xops-priv-ready-".toList
def sudoPromptPfx : List Char := "[xops-priv-prompt-".toList
def sftpReadyPfx : List Char := "XOPS_PRIV_SFTP_READY:".toList
def sftpNotFoundPfx : List Char := "XOPS_PRIV_SFTP_NOT_FOUND:".toList
def shellReadyTok (h : List Char) : List Char := shellReadyPfx ++ h ++ [']']
def sudoPromptTok (h : List Char) : List Char := sudoPromptPfx ++ h ++ [']']
def sftpReadyCore (h : List Char) : List Char := sftpReadyPfx ++ h
def sftpNotFoundTok (h : List Char) : List Char := sftpNotFoundPfx ++ h
def preFixShellBody (h inner : List Char) : List Char := "printf '%s' '".toList ++ shellReadyTok h ++ "' >&2; ".toList ++ inner
def preFixSFTPNotFound (h : List Char) : List Char := "printf '%s\\n' '".toList ++ sftpNotFoundTok h ++ "' >&2".toList
def preFixSudoPromptArg (h : List Char) : List Char := ['\''] ++ sudoPromptTok h ++ ['\'']
def postFixShellEmit (h : List Char) : List Char := "printf '".toList ++ shellReadyPfx ++ "%s]' '".toList ++ h ++ "' >&2;".toList
def postFixShellBody (h inner : List Char) : List Char := postFixShellEmit h ++ [' '] ++ inner
def postFixSFTPReady (h : List Char) : List Char :=
  "printf '".toList ++ sftpReadyPfx ++ "%s\\n' '".toList ++ h ++ "' >&2; printf '".toList ++ sftpReadyPfx ++ "%s\\n' '".toList ++ h ++ "'".toList
def postFixSFTPNotFound (h : List Char) : List Char := "printf '".toList ++ sftpNotFoundPfx ++ "%s\\n' '".toList ++ h ++ "' >&2".toList
def postFixSudoPromptArg (h : List Char) : List Char := ['\''] ++ sudoPromptPfx ++ ['\'', '\''] ++ h ++ [']', '\'']
def sampleHex : List Char := "0123456789abcdef0123456789abcdef".toList
theorem counterexample_prefix_shell_ready_self_echo : ContainsSublist (shellReadyTok sampleHex) (preFixShellBody sampleHex "id".toList) := ⟨"printf '%s' '".toList, "' >&2; id".toList, by decide⟩
theorem counterexample_prefix_sftp_notfound_self_echo : ContainsSublist (sftpNotFoundTok sampleHex) (preFixSFTPNotFound sampleHex) := ⟨"printf '%s\\n' '".toList, "' >&2".toList, by decide⟩
theorem counterexample_prefix_sudo_prompt_self_echo : ContainsSublist (sudoPromptTok sampleHex) (preFixSudoPromptArg sampleHex) := ⟨['\''], ['\''], by decide⟩

private theorem no_sublist_of_lt_length {α : Type} {needle hay : List α} (h : hay.length < needle.length) : ¬ ContainsSublist needle hay := by
  rintro ⟨pre, suf, heq⟩; have := congrArg List.length heq; simp only [List.length_append] at this; omega
private theorem no_sublist_sep {α : Type} (sep : α) (needle L R : List α) (hSep : sep ∉ needle) (hL : ¬ ContainsSublist needle L) (hR : ¬ ContainsSublist needle R) :
    ¬ ContainsSublist needle (L ++ [sep] ++ R) := by
  rintro ⟨pre, suf, heq⟩; by_cases h1 : pre.length + needle.length ≤ L.length
  · have ht : L.take (pre.length + needle.length) = pre ++ needle := by
      have htk := congrArg (List.take (pre.length + needle.length)) heq
      rw [List.append_assoc L, List.take_append_of_le_length h1, ← List.length_append, List.take_left] at htk; simpa only [List.length_append] using htk
    exact hL ⟨pre, L.drop (pre.length + needle.length), by simpa [ht, List.append_assoc] using (List.take_append_drop (pre.length + needle.length) L).symm⟩
  · by_cases h2 : L.length + 1 ≤ pre.length
    · have hd := congrArg (List.drop (L.length + 1)) heq
      have hl : (L ++ [sep] ++ R).drop (L.length + 1) = R := by rw [List.drop_append_of_le_length (by simp)]; simp
      have hr : (pre ++ needle ++ suf).drop (L.length + 1) = pre.drop (L.length + 1) ++ needle ++ suf := by rw [List.append_assoc, List.drop_append_of_le_length h2, List.append_assoc]
      rw [hl, hr] at hd; exact hR ⟨pre.drop (L.length + 1), suf, hd⟩
    · have hgetL : (L ++ [sep] ++ R)[L.length]? = some sep := by rw [List.append_assoc, List.getElem?_append_right (Nat.le_refl _)]; simp
      have hgetR : (pre ++ needle ++ suf)[L.length]? = needle[L.length - pre.length]? := by rw [List.append_assoc, List.getElem?_append_right (by omega), List.getElem?_append_left (by omega)]
      rw [heq, hgetR] at hgetL; exact hSep (List.mem_of_getElem? hgetL)
private theorem no_sublist_sep_lt {α : Type} {needle L R : List α} (sep : α) (hSep : sep ∉ needle) (hL : L.length < needle.length) (hR : ¬ ContainsSublist needle R) :
    ¬ ContainsSublist needle (L ++ [sep] ++ R) := no_sublist_sep sep needle L R hSep (no_sublist_of_lt_length hL) hR
def isShellEscChar (c : Char) : Bool := c == '\'' || c == '\\' || c == '!' || c == '\n'
def isSentinelSafeChar (c : Char) : Bool := !(c == ' ' || c == '%' || isShellEscChar c)
private theorem quoteCharFor_ne_nil (d : OuterDialect) (x : Char) : quoteCharFor d x ≠ [] := by
  cases d <;> simp only [quoteCharFor] <;> (try split) <;> (try split) <;> (try split) <;> simp
private theorem quoteCharFor_esc (d : OuterDialect) (x : Char) :
    (isShellEscChar x = false → quoteCharFor d x = [x]) ∧ (isShellEscChar x = true → ∀ y ∈ quoteCharFor d x, isShellEscChar y = true) := by
  constructor
  · intro h; simp only [isShellEscChar, Bool.or_eq_false_iff] at h; cases d <;> simp [quoteCharFor, h.1.1.1, h.1.1.2, h.1.2, h.2]
  · intro h y hy; cases d <;> simp only [quoteCharFor] at hy <;> (try split at hy) <;> (try split at hy) <;> (try split at hy)
    all_goals first | (cases List.mem_singleton.mp hy; exact h) | exact List.all_eq_true.mp (by decide) y hy
private theorem no_sublist_quote_flatMap (d : OuterDialect) (needle : List Char) (hne : needle ≠ []) (hSafe : ∀ c ∈ needle, isShellEscChar c = false) :
    ∀ xs, ContainsSublist needle (xs.flatMap (quoteCharFor d)) → ContainsSublist needle xs := by
  have hpref : ∀ (n ys : List Char), (∀ c ∈ n, isShellEscChar c = false) → (∃ s, ys.flatMap (quoteCharFor d) = n ++ s) → ∃ s', ys = n ++ s' := by
    intro n; induction n with
    | nil => intro ys _ _; exact ⟨ys, rfl⟩
    | cons a as ih =>
      intro ys hs ⟨s, heq⟩; cases ys with | nil => simp at heq | cons y yt =>
        rw [List.flatMap_cons] at heq; cases hy : isShellEscChar y with
        | true =>
          rcases List.exists_cons_of_ne_nil (quoteCharFor_ne_nil d y) with ⟨z, zs, hq⟩
          rw [hq] at heq; simp only [List.cons_append, List.cons.injEq] at heq; rcases heq with ⟨rfl, _⟩
          have := (quoteCharFor_esc d y).2 hy z (by rw [hq]; simp); have := hs z (by simp); simp_all
        | false =>
          rw [(quoteCharFor_esc d y).1 hy] at heq; simp only [List.cons_append, List.nil_append, List.cons.injEq] at heq
          rcases ih yt (fun c hc => hs c (by simp [hc])) ⟨s, heq.2⟩ with ⟨s', rfl⟩; exact ⟨s', by simp [heq.1]⟩
  intro xs; induction xs with
  | nil => rintro ⟨p, q, heq⟩; cases p <;> simp at heq; exact absurd heq.1 hne
  | cons x xt ih =>
    intro hsub; rw [List.flatMap_cons] at hsub; cases hx : isShellEscChar x with
    | true =>
      rcases hsub with ⟨pre, suf, heq⟩
      have hlen : (quoteCharFor d x).length ≤ pre.length := by
        by_cases hlt : pre.length < (quoteCharFor d x).length
        · cases needle with | nil => exact absurd rfl hne | cons n0 ns =>
            have hg1 : (quoteCharFor d x ++ xt.flatMap (quoteCharFor d))[pre.length]? = (quoteCharFor d x)[pre.length]? := List.getElem?_append_left hlt
            have hg2 : (pre ++ (n0 :: ns) ++ suf)[pre.length]? = some n0 := by rw [List.append_assoc, List.getElem?_append_right (Nat.le_refl _)]; simp
            rw [heq, hg2] at hg1; have := (quoteCharFor_esc d x).2 hx n0 (List.mem_of_getElem? hg1.symm); have := hSafe n0 (by simp); simp_all
        · exact Nat.le_of_not_lt hlt
      have hd := congrArg (List.drop (quoteCharFor d x).length) heq; rw [List.drop_left, List.append_assoc, List.drop_append_of_le_length hlen, ← List.append_assoc] at hd
      rcases ih ⟨pre.drop (quoteCharFor d x).length, suf, hd⟩ with ⟨p, q, rfl⟩; exact ⟨x :: p, q, rfl⟩
    | false =>
      rw [(quoteCharFor_esc d x).1 hx, List.singleton_append] at hsub; rcases hsub with ⟨pre, suf, heq⟩; cases pre with
      | nil => have h1 : (x :: xt).flatMap (quoteCharFor d) = needle ++ suf := by rw [List.flatMap_cons, (quoteCharFor_esc d x).1 hx]; simpa using heq
               rcases hpref needle (x :: xt) hSafe ⟨suf, h1⟩ with ⟨s', hs'⟩; exact ⟨[], s', hs'⟩
      | cons _ ps => simp only [List.cons_append, List.cons.injEq] at heq; rcases ih ⟨ps, suf, heq.2⟩ with ⟨p, q, rfl⟩; exact ⟨x :: p, q, rfl⟩
/-- Outer POSIX/Fish/Csh single-quoting can never manufacture an escape-char-free sentinel token. -/
theorem no_sublist_quoteOuterBody (d : OuterDialect) (needle body : List Char) (hne : needle ≠ []) (hSafe : ∀ c ∈ needle, isShellEscChar c = false)
    (hNo : ¬ ContainsSublist needle body) : ¬ ContainsSublist needle (quoteOuterBody d body) := by
  have hQt : '\'' ∉ needle := fun hm => by have := hSafe '\'' hm; simp [isShellEscChar] at this
  have hNil : ¬ ContainsSublist needle [] := no_sublist_of_lt_length (by cases needle with | nil => exact absurd rfl hne | cons _ _ => simp)
  have hMid : ¬ ContainsSublist needle (body.flatMap (quoteCharFor d) ++ ['\'']) := by
    simpa using no_sublist_sep '\'' needle (body.flatMap (quoteCharFor d)) [] hQt (fun h => hNo (no_sublist_quote_flatMap d needle hne hSafe body h)) hNil
  simpa [quoteOuterBody] using no_sublist_sep '\'' needle [] (body.flatMap (quoteCharFor d) ++ ['\'']) hQt hNil hMid
private theorem tok_all_safe (pfx h suf : List Char) (hp : pfx.all isSentinelSafeChar = true) (hh : ∀ c ∈ h, isLowerHexChar c = true) (hs : suf.all isSentinelSafeChar = true) :
    ∀ c ∈ pfx ++ h ++ suf, isSentinelSafeChar c = true := by
  intro c hc; simp only [List.mem_append] at hc; rcases hc with (h1 | h2) | h3
  · exact List.all_eq_true.mp hp c h1
  · have hhex := hh c h2; unfold isLowerHexChar at hhex; simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at hhex
    unfold isSentinelSafeChar isShellEscChar; simp only [Bool.not_eq_true', Bool.or_eq_false_iff, beq_eq_false_iff_ne]
    refine ⟨⟨?_, ?_⟩, ⟨⟨⟨?_, ?_⟩, ?_⟩, ?_⟩⟩ <;> (intro heq; subst heq; simp at hhex)
  · exact List.all_eq_true.mp hs c h3
private theorem not_mem_of_unsafe {tok : List Char} {c : Char} (hS : ∀ x ∈ tok, isSentinelSafeChar x = true) (hB : isSentinelSafeChar c = false) : c ∉ tok :=
  fun hm => by have := hS c hm; simp [hB] at this
private theorem no_esc_of_safe {tok : List Char} (hS : ∀ x ∈ tok, isSentinelSafeChar x = true) : ∀ x ∈ tok, isShellEscChar x = false := by
  intro x hx; have := hS x hx; unfold isSentinelSafeChar at this; simp only [Bool.not_eq_true', Bool.or_eq_false_iff] at this; exact this.2
private theorem no_sublist_printf {tok a b h : List Char} (lead pfx mid tail : List Char)
    (hEqA : a = lead ++ ['\''] ++ pfx ++ ['%'] ++ mid ++ ['\'']) (hEqB : b = ['\''] ++ tail)
    (hS : ∀ x ∈ tok, isSentinelSafeChar x = true) (hl : lead.length < tok.length) (hp : pfx.length < tok.length)
    (hm : mid.length < tok.length) (hh : h.length < tok.length) (ht : ¬ ContainsSublist tok tail) : ¬ ContainsSublist tok (a ++ h ++ b) := by
  rw [hEqA, hEqB]; have hQt := not_mem_of_unsafe hS (by decide : isSentinelSafeChar '\'' = false)
  have hPct := not_mem_of_unsafe hS (by decide : isSentinelSafeChar '%' = false)
  simpa only [List.append_assoc] using no_sublist_sep_lt '\'' hQt hl (no_sublist_sep_lt '%' hPct hp (no_sublist_sep_lt '\'' hQt hm (no_sublist_sep_lt '\'' hQt hh ht)))

/-- Unbounded sentinel non-self-containment under the true nonce-independence precondition
    `¬ ContainsSublist (shellReadyTok h) inner` across raw AND outer-quoted POSIX/Fish/Csh commands. -/
theorem sentinel_non_self_containment (d : OuterDialect) (h p : List Char)
    (hh : ValidNonce h) (hp : ValidNonce p) (inner : List Char) (hInner : ¬ ContainsSublist (shellReadyTok h) inner) :
    ¬ ContainsSublist (shellReadyTok h) (postFixShellBody h inner) ∧ ¬ ContainsSublist (shellReadyTok h) (quoteOuterBody d (postFixShellBody h inner)) ∧
    ¬ ContainsSublist (sftpReadyCore h) (postFixSFTPReady h) ∧ ¬ ContainsSublist (sftpNotFoundTok h) (postFixSFTPNotFound h) ∧
    ¬ ContainsSublist (sudoPromptTok p) (postFixSudoPromptArg p) ∧ ¬ ContainsSublist (sftpReadyCore h) (quoteOuterBody d (postFixSFTPReady h)) ∧
    ¬ ContainsSublist (sftpNotFoundTok h) (quoteOuterBody d (postFixSFTPNotFound h)) := by
  have hhPos : 0 < h.length := by cases h with | nil => exact absurd rfl hh.1 | cons _ _ => simp
  have hpPos : 0 < p.length := by cases p with | nil => exact absurd rfl hp.1 | cons _ _ => simp
  have hShSafe := tok_all_safe shellReadyPfx h [']'] (by decide) hh.2 (by decide)
  have hSrSafe := tok_all_safe sftpReadyPfx h [] (by decide) hh.2 (by decide)
  have hSnSafe := tok_all_safe sftpNotFoundPfx h [] (by decide) hh.2 (by decide)
  have hSpSafe := tok_all_safe sudoPromptPfx p [']'] (by decide) hp.2 (by decide)
  simp only [List.append_nil] at hSrSafe hSnSafe
  have hShEmit : ¬ ContainsSublist (shellReadyTok h) (postFixShellEmit h) :=
    no_sublist_printf "printf ".toList shellReadyPfx "s]' ".toList " >&2;".toList (by decide) (by decide) hShSafe (by simp [shellReadyTok, shellReadyPfx] <;> omega) (by simp [shellReadyTok, shellReadyPfx] <;> omega) (by simp [shellReadyTok, shellReadyPfx] <;> omega) (by simp [shellReadyTok, shellReadyPfx] <;> omega) (no_sublist_of_lt_length (by simp [shellReadyTok, shellReadyPfx] <;> omega))
  have hShBody : ¬ ContainsSublist (shellReadyTok h) (postFixShellBody h inner) := no_sublist_sep ' ' _ _ _ (not_mem_of_unsafe hShSafe (by decide)) hShEmit hInner
  have hSR2 : ¬ ContainsSublist (sftpReadyCore h) ((" >&2; printf '".toList ++ sftpReadyPfx ++ "%s\\n' '".toList) ++ h ++ "'".toList) :=
    no_sublist_printf " >&2; printf ".toList sftpReadyPfx "s\\n' ".toList [] (by decide) (by decide) hSrSafe (by simp [sftpReadyCore, sftpReadyPfx] <;> omega) (by simp [sftpReadyCore, sftpReadyPfx] <;> omega) (by simp [sftpReadyCore, sftpReadyPfx] <;> omega) (by simp [sftpReadyCore, sftpReadyPfx] <;> omega) (no_sublist_of_lt_length (by simp [sftpReadyCore, sftpReadyPfx] <;> omega))
  have hSR : ¬ ContainsSublist (sftpReadyCore h) (postFixSFTPReady h) := by
    have h1 : "' >&2; printf '".toList = ['\''] ++ " >&2; printf '".toList := by decide
    have hEq : postFixSFTPReady h = ("printf '".toList ++ sftpReadyPfx ++ "%s\\n' '".toList) ++ h ++ (['\''] ++ ((" >&2; printf '".toList ++ sftpReadyPfx ++ "%s\\n' '".toList) ++ h ++ "'".toList)) := by simp only [postFixSFTPReady, h1, List.append_assoc]
    rw [hEq]; exact no_sublist_printf "printf ".toList sftpReadyPfx "s\\n' ".toList _ (by decide) rfl hSrSafe (by simp [sftpReadyCore, sftpReadyPfx] <;> omega) (by simp [sftpReadyCore, sftpReadyPfx] <;> omega) (by simp [sftpReadyCore, sftpReadyPfx] <;> omega) (by simp [sftpReadyCore, sftpReadyPfx] <;> omega) hSR2
  have hSN : ¬ ContainsSublist (sftpNotFoundTok h) (postFixSFTPNotFound h) :=
    no_sublist_printf "printf ".toList sftpNotFoundPfx "s\\n' ".toList " >&2".toList (by decide) (by decide) hSnSafe (by simp [sftpNotFoundTok, sftpNotFoundPfx] <;> omega) (by simp [sftpNotFoundTok, sftpNotFoundPfx] <;> omega) (by simp [sftpNotFoundTok, sftpNotFoundPfx] <;> omega) (by simp [sftpNotFoundTok, sftpNotFoundPfx] <;> omega) (no_sublist_of_lt_length (by simp [sftpNotFoundTok, sftpNotFoundPfx] <;> omega))
  have hSP : ¬ ContainsSublist (sudoPromptTok p) (postFixSudoPromptArg p) := by
    have hEq : postFixSudoPromptArg p = [] ++ ['\''] ++ (sudoPromptPfx ++ ['\''] ++ ([] ++ ['\''] ++ ((p ++ [']']) ++ ['\''] ++ []))) := by
      simp only [postFixSudoPromptArg, List.nil_append, List.append_nil, List.cons_append, List.append_assoc]
    rw [hEq]; have hQt := not_mem_of_unsafe hSpSafe (by decide : isSentinelSafeChar '\'' = false)
    exact no_sublist_sep_lt '\'' hQt (by simp [sudoPromptTok, sudoPromptPfx]) (no_sublist_sep_lt '\'' hQt (by simp [sudoPromptTok, sudoPromptPfx] <;> omega)
      (no_sublist_sep_lt '\'' hQt (by simp [sudoPromptTok, sudoPromptPfx]) (no_sublist_sep_lt '\'' hQt (by simp [sudoPromptTok, sudoPromptPfx] <;> omega) (no_sublist_of_lt_length (by simp [sudoPromptTok, sudoPromptPfx])))))
  exact ⟨hShBody, no_sublist_quoteOuterBody d _ _ (by simp [shellReadyTok, shellReadyPfx]) (no_esc_of_safe hShSafe) hShBody, hSR, hSN, hSP,
    no_sublist_quoteOuterBody d _ _ (by simp [sftpReadyCore, sftpReadyPfx]) (no_esc_of_safe hSrSafe) hSR, no_sublist_quoteOuterBody d _ _ (by simp [sftpNotFoundTok, sftpNotFoundPfx]) (no_esc_of_safe hSnSafe) hSN⟩

/-! ### 3. Bounded `pending` Scanner Invariant (`framing.go`, `stream_handshake.go`) -/
def trimToKeep (keep : Nat) (pending : List UInt8) : List UInt8 := if pending.length ≤ keep then pending else pending.drop (pending.length - keep)
private theorem trimToKeep_le (keep : Nat) (xs : List UInt8) : (trimToKeep keep xs).length ≤ keep := by
  unfold trimToKeep; split <;> first | assumption | (simp only [List.length_drop]; omega)
structure ScannerState where
  pending : List UInt8
  consumed : Nat
  hasCustomRE : Bool
  customExhausted : Bool
  deriving DecidableEq, Repr
def preFixFeedStep (keep : Nat) (st : ScannerState) (chunk : List UInt8) (needMore : Bool) : ScannerState :=
  let p := st.pending ++ chunk; if !needMore then let t := trimToKeep keep p; { st with pending := t, consumed := st.consumed + (p.length - t.length) } else { st with pending := p }
def postFixFeedStep (keep maxCustomWin : Nat) (st : ScannerState) (chunk : List UInt8) (_needMoreDefault : Bool) : ScannerState :=
  let p := st.pending ++ chunk; let rem := maxCustomWin - st.consumed
  if !st.hasCustomRE then let t := trimToKeep keep p; { st with pending := t, consumed := st.consumed + (p.length - t.length) }
  else if !st.customExhausted && rem > 0 && p.length < rem then { st with pending := p }
  else let t := trimToKeep keep p; { st with pending := t, consumed := st.consumed + (p.length - t.length), customExhausted := true }
theorem counterexample_prefix_pending_unbounded :
    let st5 := (List.replicate 5 [0x70, 0x70, 0x70, 0x70, 0x70]).foldl (fun s c => preFixFeedStep 12 s c true) ⟨[], 0, false, false⟩
    st5.pending.length = 25 ∧ 25 > 12 := ⟨by decide, by decide⟩
theorem trim_preserves_suffix (keep : Nat) (xs suf : List UInt8) (hsuf : ∃ pre, xs = pre ++ suf) (hlen : suf.length ≤ keep) : ∃ pre', trimToKeep keep xs = pre' ++ suf := by
  unfold trimToKeep; split <;> first | exact hsuf | (rename_i hgt; rcases hsuf with ⟨pre, rfl⟩; simp only [List.length_append] at hgt ⊢; exact ⟨pre.drop (pre.length + suf.length - keep), by rw [List.drop_append_of_le_length (by omega)]⟩)
theorem scanner_pending_bounded (keep maxCustomWin : Nat) (chunks : List (List UInt8 × Bool)) (st0 : ScannerState)
    (h0 : st0.pending.length ≤ if st0.hasCustomRE then max keep maxCustomWin else keep) :
    let stN := chunks.foldl (fun s cb => postFixFeedStep keep maxCustomWin s cb.1 cb.2) st0
    stN.pending.length ≤ if st0.hasCustomRE then max keep maxCustomWin else keep := by
  induction chunks generalizing st0 with
  | nil => exact h0
  | cons cb rest ih =>
    simp only [List.foldl_cons]
    have hre : (postFixFeedStep keep maxCustomWin st0 cb.1 cb.2).hasCustomRE = st0.hasCustomRE := by unfold postFixFeedStep; dsimp only; split <;> first | rfl | (split <;> rfl)
    have hstep : (postFixFeedStep keep maxCustomWin st0 cb.1 cb.2).pending.length ≤ if st0.hasCustomRE then max keep maxCustomWin else keep := by
      unfold postFixFeedStep; dsimp only; cases hc : st0.hasCustomRE with
      | false => simp only [Bool.not_false, ↓reduceIte]; exact trimToKeep_le keep _
      | true =>
        simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]; split
        · rename_i hcond; dsimp only; simp only [Bool.and_eq_true, decide_eq_true_eq] at hcond; omega
        · dsimp only; exact Nat.le_trans (trimToKeep_le keep _) (Nat.le_max_left _ _)
    simpa [hre] using ih (postFixFeedStep keep maxCustomWin st0 cb.1 cb.2) (by rw [hre]; exact hstep)

/-! ### 4. ANSI-First Fixed-Point Token Sanitization (`diag_sanitize.go`) -/
def stripEscapesAux : Bool → Bool → List Char → List Char
  | _, _, [] => []
  | true, _, c :: rest => if 0x40 ≤ c.toNat && c.toNat ≤ 0x7E then stripEscapesAux false false rest else stripEscapesAux true false rest
  | false, true, c :: rest => if c == '[' then stripEscapesAux true false rest else stripEscapesAux false false rest
  | false, false, c :: rest => if c == '\x1b' then stripEscapesAux false true rest else if 0x80 ≤ c.toNat && c.toNat ≤ 0x9F then stripEscapesAux false false rest else c :: stripEscapesAux false false rest
def stripEscapes (s : List Char) : List Char := stripEscapesAux false false s
def trimRightCRLF (s : List Char) : List Char := (s.reverse.dropWhile fun c => c == '\r' || c == '\n').reverse
def normalizeTokens (toks : List (List Char)) : List (List Char) := (toks.map fun t => stripEscapes (trimRightCRLF t)).filter fun t => !t.isEmpty
def removeFirst (tok s : List Char) : Option (List Char) := match indexList s tok with | none => none | some idx => some (s.take idx ++ s.drop (idx + tok.length))
def removeAnyToken : List (List Char) → List Char → Option (List Char)
  | [], _ => none
  | t :: ts, s => match removeFirst t s with | some s' => some s' | none => removeAnyToken ts s
def stripTokensFixedPoint (toks : List (List Char)) : Nat → List Char → List Char
  | 0, s => s
  | fuel + 1, s => match removeAnyToken toks s with | none => s | some s' => stripTokensFixedPoint toks fuel s'
def preFixSanitize (raw : List Char) (toks : List (List Char)) (maxBytes : Nat) : List Char :=
  (stripEscapes (toks.foldl (fun acc t => match removeFirst t acc with | some a => a | none => acc) raw)).take maxBytes
def postFixSanitize (raw : List Char) (toks : List (List Char)) (maxBytes : Nat) : List Char :=
  let nt := normalizeTokens toks; let clean := stripEscapes raw; (stripTokensFixedPoint nt (clean.length + 1) clean).take maxBytes
theorem counterexample_prefix_ansi_split_reassembly :
    preFixSanitize "[to\x1b[31mk] err".toList ["[tok]".toList] 64 = "[tok] err".toList ∧ postFixSanitize "[to\x1b[31mk] err".toList ["[tok]".toList] 64 = " err".toList := ⟨by decide, by decide⟩
theorem counterexample_prefix_nested_token_reassembly :
    preFixSanitize "[[tok]tok]".toList ["[tok]".toList] 64 = "[tok]".toList ∧ postFixSanitize "[[tok]tok]".toList ["[tok]".toList] 64 = [] := ⟨by decide, by decide⟩
theorem counterexample_prefix_sftp_crlf_nonce_leak :
    preFixSanitize "XOPS_PRIV_SFTP_READY:deadbeef\r\n".toList ["XOPS_PRIV_SFTP_READY:deadbeef\n".toList] 64 = "XOPS_PRIV_SFTP_READY:deadbeef\r\n".toList ∧
    postFixSanitize "XOPS_PRIV_SFTP_READY:deadbeef\r\n".toList ["XOPS_PRIV_SFTP_READY:deadbeef\n".toList] 64 = "\r\n".toList := ⟨by decide, by decide⟩
private theorem removeFirst_length_lt (tok s s' : List Char) (h : removeFirst tok s = some s') : s'.length < s.length := by
  unfold removeFirst at h; cases hfind : indexList s tok with
  | none => rw [hfind] at h; cases h
  | some idx =>
    rw [hfind] at h; cases h; unfold indexList at hfind; split at hfind
    · cases hfind
    · rename_i hne; have hpos : 0 < tok.length := by cases tok <;> simp_all
      rcases indexListAux_spec tok 0 s idx hfind with ⟨_, hlen, _⟩; simp only [Nat.sub_zero] at hlen; simp only [List.length_append, List.length_take, List.length_drop]; omega
private theorem removeAnyToken_length_lt (toks : List (List Char)) (s s' : List Char) (h : removeAnyToken toks s = some s') : s'.length < s.length := by
  induction toks with | nil => simp [removeAnyToken] at h | cons t ts ih => unfold removeAnyToken at h; cases hf : removeFirst t s with
    | some _ => rw [hf] at h; cases h; exact removeFirst_length_lt t s s' hf
    | none => rw [hf] at h; exact ih h
private theorem removeAnyToken_none_absent (toks : List (List Char)) (s : List Char) (hnone : removeAnyToken toks s = none) : ∀ t ∈ toks, t ≠ [] → ¬ ContainsSublist t s := by
  induction toks with | nil => intro t ht; cases ht | cons t0 ts ih =>
    unfold removeAnyToken at hnone; cases hf : removeFirst t0 s with
    | some _ => rw [hf] at hnone; cases hnone
    | none =>
      rw [hf] at hnone; intro t ht hne; rcases List.mem_cons.mp ht with rfl | hmem
      · unfold removeFirst at hf; cases hi : indexList s t with | none => exact indexList_none_no_sublist s t hne hi | some _ => rw [hi] at hf; cases hf
      · exact ih hnone t hmem hne
private theorem stripTokensFixedPoint_absent (toks : List (List Char)) (fuel : Nat) (s : List Char) (hfuel : s.length < fuel) :
    ∀ t ∈ toks, t ≠ [] → ¬ ContainsSublist t (stripTokensFixedPoint toks fuel s) := by
  induction fuel generalizing s with | zero => omega | succ f ih => unfold stripTokensFixedPoint; cases hrem : removeAnyToken toks s with
    | none => exact removeAnyToken_none_absent toks s hrem
    | some s' => exact ih s' (by have := removeAnyToken_length_lt toks s s' hrem; omega)
theorem sanitize_token_absent (raw : List Char) (toks : List (List Char)) (maxBytes : Nat) :
    (postFixSanitize raw toks maxBytes).length ≤ maxBytes ∧ ∀ t ∈ normalizeTokens toks, ¬ ContainsSublist t (postFixSanitize raw toks maxBytes) := by
  unfold postFixSanitize; refine ⟨by simp [List.length_take, Nat.min_le_left], fun t ht ⟨pre, suf, heq⟩ => ?_⟩
  have hne : t ≠ [] := by have := (List.mem_filter.mp ht).2; cases t <;> simp_all
  exact stripTokensFixedPoint_absent (normalizeTokens toks) ((stripEscapes raw).length + 1) (stripEscapes raw) (Nat.lt_succ_self _) t ht hne
    ⟨pre, suf ++ (stripTokensFixedPoint (normalizeTokens toks) ((stripEscapes raw).length + 1) (stripEscapes raw)).drop maxBytes, by rw [← List.append_assoc, ← heq, List.take_append_drop]⟩

end XOps.PrivFraming
/-! ### 5. Axiom Cleanliness Audit -/
#print axioms XOps.PrivFraming.counterexample_prefix_expanding_utf8_panic
#print axioms XOps.PrivFraming.counterexample_prefix_dotted_i_offset_corrupt
#print axioms XOps.PrivFraming.counterexample_prefix_kelvin_duplicate_prompt
#print axioms XOps.PrivFraming.counterexample_prefix_shell_ready_self_echo
#print axioms XOps.PrivFraming.counterexample_prefix_sftp_notfound_self_echo
#print axioms XOps.PrivFraming.counterexample_prefix_sudo_prompt_self_echo
#print axioms XOps.PrivFraming.counterexample_prefix_pending_unbounded
#print axioms XOps.PrivFraming.counterexample_prefix_ansi_split_reassembly
#print axioms XOps.PrivFraming.counterexample_prefix_nested_token_reassembly
#print axioms XOps.PrivFraming.counterexample_prefix_sftp_crlf_nonce_leak
#print axioms XOps.PrivFraming.prompt_match_byte_bounds
#print axioms XOps.PrivFraming.no_sublist_quoteOuterBody
#print axioms XOps.PrivFraming.sentinel_non_self_containment
#print axioms XOps.PrivFraming.trim_preserves_suffix
#print axioms XOps.PrivFraming.scanner_pending_bounded
#print axioms XOps.PrivFraming.sanitize_token_absent
