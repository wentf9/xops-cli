/-!
  specs/lean/TransferPatch.lean — Standalone Lean 4 formal falsification & soundness spec (Slice 3C):
  SFTP v3 aliased/case-only rename, fixed-width `Int64` bounded-read arithmetic, `fuzzy_patch` EOL &
  common-minimum-indent algebra, persistent local symlink-graph containment, and `Chtimes` bottom-up order.
  Verify with: `lean specs/lean/TransferPatch.lean`
-/
namespace XOps.TransferPatch

/-! ### 1. Legacy SFTP v3 Rename Self-Delete & Windows Subtree Overlap -/
def isASCIIUpper (c : Char) : Bool := 65 ≤ c.toNat && c.toNat ≤ 90
def toLowerASCIIChar (c : Char) : Char := if isASCIIUpper c then Char.ofNat (c.toNat + 32) else c
def toLowerASCII (s : List Char) : List Char := s.map toLowerASCIIChar
def eqFoldASCII (a b : List Char) : Bool := toLowerASCII a == toLowerASCII b
structure AliasedFS where
  isWin : Bool
  caseInsensitive : Bool
  hasDevIno : Bool
  canonEntry : List Char → List Char
  entries : List Char → Option Nat
def AliasedFS.physKey (fs : AliasedFS) (p : List Char) : List Char :=
  if fs.caseInsensitive then toLowerASCII (fs.canonEntry p) else fs.canonEntry p
def AliasedFS.lstat (fs : AliasedFS) (p : List Char) : Option Nat := fs.entries (fs.physKey p)
def AliasedFS.removeKey (fs : AliasedFS) (k : List Char) : AliasedFS :=
  { fs with entries := fun x => if x == k then none else fs.entries x }
def AliasedFS.fxpRenameV3 (fs : AliasedFS) (src dst : List Char) : Option AliasedFS :=
  match fs.entries (fs.physKey src), fs.entries (fs.physKey dst) with
  | some ino, none =>
    let ks := fs.physKey src; let kd := fs.physKey dst
    some { fs with entries := fun x => if x == kd then some ino else if x == ks then none else fs.entries x }
  | _, _ => none
def preFixAtomicRenameOverwrite (fs : AliasedFS) (src dst : List Char) : AliasedFS :=
  match fs.fxpRenameV3 src dst with
  | some fs' => fs' | none => let fsR := fs.removeKey (fs.physKey dst); (fsR.fxpRenameV3 src dst).getD fsR
def postFixCanSafelyRemove (fs : AliasedFS) (src dst : List Char) : Bool :=
  match fs.lstat src, fs.lstat dst with
  | some inoS, some inoD =>
    let cs := fs.canonEntry src; let cd := fs.canonEntry dst
    (!fs.hasDevIno || inoS != inoD) && (cs != cd) && ((!fs.isWin && fs.hasDevIno) || !eqFoldASCII cs cd)
  | _, _ => false
def postFixAtomicRenameOverwrite (fs : AliasedFS) (src dst : List Char) : AliasedFS :=
  match fs.fxpRenameV3 src dst with
  | some fs' => fs'
  | none => if postFixCanSafelyRemove fs src dst then
      let fsR := fs.removeKey (fs.physKey dst); (fsR.fxpRenameV3 src dst).getD fsR else fs
private def winCaseOnlyFS : AliasedFS :=
  { isWin := true, caseInsensitive := true, hasDevIno := false, canonEntry := id
    entries := fun k => if k == toLowerASCII "/C:/foo.txt".toList then some 42 else none }
private def posixSymlinkAliasFS : AliasedFS :=
  { isWin := false, caseInsensitive := false, hasDevIno := false
    canonEntry := fun p => if p == "/alias/foo.txt".toList then "/real/foo.txt".toList else p
    entries := fun k => if k == "/real/foo.txt".toList then some 7 else none }
theorem counterexample_sftp_v3_case_only_self_delete :
    let fs' := preFixAtomicRenameOverwrite winCaseOnlyFS "/C:/foo.txt".toList "/C:/FOO.txt".toList
    fs'.lstat "/C:/foo.txt".toList = none ∧ fs'.lstat "/C:/FOO.txt".toList = none := by decide
theorem counterexample_sftp_v3_alias_self_delete :
    let fs' := preFixAtomicRenameOverwrite posixSymlinkAliasFS "/alias/foo.txt".toList "/real/foo.txt".toList
    fs'.lstat "/alias/foo.txt".toList = none ∧ fs'.lstat "/real/foo.txt".toList = none := by decide
private theorem postFixCanSafelyRemove_distinct_physKey (fs : AliasedFS) (src dst : List Char)
    (h : postFixCanSafelyRemove fs src dst = true) : fs.physKey src ≠ fs.physKey dst := by
  intro heq; unfold postFixCanSafelyRemove at h
  cases hs : fs.lstat src with | none => simp [hs] at h | some inoS =>
  cases hd : fs.lstat dst with | none => simp [hs, hd] at h | some inoD =>
  simp only [hs, hd, Bool.and_eq_true, Bool.or_eq_true, Bool.not_eq_true', bne_iff_ne, ne_eq] at h
  have hsame : inoS = inoD := Option.some.inj (by have h1 : fs.entries (fs.physKey src) = some inoS := hs; rw [heq] at h1; exact h1.symm.trans hd)
  rcases h with ⟨⟨hIno, hCanon⟩, hFold⟩
  cases hci : fs.caseInsensitive with
  | false => unfold AliasedFS.physKey at heq; simp [hci] at heq; exact hCanon heq
  | true =>
    unfold AliasedFS.physKey at heq; simp [hci] at heq
    cases hdev : fs.hasDevIno with | true => simp [hdev] at hIno; exact hIno hsame | false => simp [hdev, eqFoldASCII, heq] at hFold
private theorem fxpRenameV3_preserves_inode (fs fs' : AliasedFS) (src dst : List Char) (inoS : Nat)
    (hsrc : fs.lstat src = some inoS) (hr : fs.fxpRenameV3 src dst = some fs') : fs'.lstat dst = some inoS := by
  unfold AliasedFS.fxpRenameV3 at hr
  cases h1 : fs.entries (fs.physKey src) <;> cases h2 : fs.entries (fs.physKey dst) <;> simp [h1, h2] at hr
  have hinj := Option.some.inj (hsrc.symm.trans h1); subst hr; subst hinj; simp [AliasedFS.lstat, AliasedFS.physKey]
theorem rename_no_self_delete (fs : AliasedFS) (src dst : List Char) (inoS : Nat) (hsrc : fs.lstat src = some inoS) :
    let fs' := postFixAtomicRenameOverwrite fs src dst
    fs'.lstat src = some inoS ∨ fs'.lstat dst = some inoS := by
  dsimp only [postFixAtomicRenameOverwrite]
  cases hr1 : fs.fxpRenameV3 src dst with
  | some fs1 => right; exact fxpRenameV3_preserves_inode fs fs1 src dst inoS hsrc hr1
  | none =>
    cases hsafe : postFixCanSafelyRemove fs src dst with | false => left; exact hsrc | true =>
    have hne := postFixCanSafelyRemove_distinct_physKey fs src dst hsafe
    let fsR := fs.removeKey (fs.physKey dst)
    have hsrcR : fsR.lstat src = some inoS := by
      change (if fs.physKey src == fs.physKey dst then none else fs.entries (fs.physKey src)) = some inoS
      simp [hne, show fs.entries (fs.physKey src) = some inoS from hsrc]
    cases hr2 : fsR.fxpRenameV3 src dst with
    | none => left; exact hsrcR | some fs2 => right; exact fxpRenameV3_preserves_inode fsR fs2 src dst inoS hsrcR hr2
def preFixSubtreeOverlap (oldWire newWire : List Char) : Bool :=
  let pfx := oldWire ++ ['/']; pfx.length ≤ newWire.length && newWire.take pfx.length == pfx
def postFixSubtreeOverlap (isWin : Bool) (oldWire newWire : List Char) : Bool :=
  let pfx := oldWire ++ ['/']
  pfx.length ≤ newWire.length && if isWin then eqFoldASCII (newWire.take pfx.length) pfx else newWire.take pfx.length == pfx
theorem counterexample_win_subtree_case_miss :
    preFixSubtreeOverlap "/C:/App".toList "/C:/app/sub".toList = false ∧
    postFixSubtreeOverlap true "/C:/App".toList "/C:/app/sub".toList = true := ⟨by decide, by decide⟩
theorem win_subtree_overlap_catches_case_variants (a b : List Char)
    (h : toLowerASCII (a ++ ['/']) <+: toLowerASCII b) : postFixSubtreeOverlap true a b = true := by
  rcases h with ⟨rest, hrest⟩; have hlenEq := congrArg List.length hrest; simp [toLowerASCII] at hlenEq
  have hlen : (a ++ ['/']).length ≤ b.length := by simp; omega
  have htake : toLowerASCII (b.take (a ++ ['/']).length) = toLowerASCII (a ++ ['/']) := by
    have h1 : (toLowerASCII b).take (toLowerASCII (a ++ ['/'])).length = toLowerASCII (a ++ ['/']) := by rw [← hrest]; exact List.take_left
    simpa [toLowerASCII, List.map_take] using h1
  unfold postFixSubtreeOverlap eqFoldASCII; simp only [Bool.and_eq_true, decide_eq_true_eq, ↓reduceIte, beq_iff_eq]; exact ⟨hlen, htake⟩

/-! ### 2. Fixed-Width `Int64` Bounded-Read Arithmetic (`ops_read.go`, `remotecanon/read.go`) -/
def int64ToUInt32 (x : Int64) : UInt32 := UInt32.ofNat x.toBitVec.toNat
def preFixWant (maxReadLen maxBytes readSoFar : Int64) : UInt32 := int64ToUInt32 (min maxReadLen ((maxBytes - readSoFar) + 1))
def preFixLimitReaderArg (maxBytes : Int64) : Int64 := maxBytes + 1
def postFixWant (maxReadLen remBudget : Int64) : Int64 := if remBudget < maxReadLen then remBudget + 1 else maxReadLen
def postFixExceedsBudget (chunkLen remBudget : Int64) : Bool := chunkLen > remBudget
theorem counterexample_maxint64_read_overflow_zero : preFixWant 32768 Int64.maxValue 0 = 0 := by decide
theorem counterexample_limitreader_maxint64_overflow : preFixLimitReaderArg Int64.maxValue < 0 := by decide
private theorem int64_add_exact {a b : Int64} (hlo : -(2 ^ 63 : Int) ≤ a.toInt + b.toInt) (hhi : a.toInt + b.toInt < 2 ^ 63) :
    (a + b).toInt = a.toInt + b.toInt := by rw [Int64.toInt_add]; exact Int.bmod_eq_of_le hlo hhi
private theorem int64_sub_exact {a b : Int64} (hlo : -(2 ^ 63 : Int) ≤ a.toInt - b.toInt) (hhi : a.toInt - b.toInt < 2 ^ 63) :
    (a - b).toInt = a.toInt - b.toInt := by rw [Int64.toInt_sub]; exact Int.bmod_eq_of_le hlo hhi
private theorem int64ToUInt32_small {w : Int64} (h0 : 0 ≤ w.toInt) (hhi : w.toInt < 2 ^ 32) :
    (int64ToUInt32 w).toNat = w.toInt.toNat := by
  have hbv : w.toBitVec.toInt = w.toInt := rfl; rw [BitVec.toInt_eq_toNat_cond] at hbv
  have hnat : w.toBitVec.toNat = w.toInt.toNat := by split at hbv <;> omega
  have hmod : (UInt32.ofNat w.toBitVec.toNat).toNat = w.toBitVec.toNat % 2 ^ 32 := by simp [UInt32.ofNat, UInt32.toNat]
  unfold int64ToUInt32; rw [hmod, hnat, Nat.mod_eq_of_lt (by omega)]
theorem postFixWant_no_overflow_exact (maxReadLen maxBytes readSoFar : Int64)
    (hMaxLo : (1 : Int64) ≤ maxReadLen) (hMaxHi : maxReadLen ≤ (262144 : Int64))
    (hRead0 : (0 : Int64) ≤ readSoFar) (hReadLe : readSoFar ≤ maxBytes) :
    let rem := maxBytes - readSoFar; let w := postFixWant maxReadLen rem
    (1 : Int64) ≤ w ∧ w ≤ maxReadLen ∧ w.toInt = min maxReadLen.toInt (rem.toInt + 1) ∧
    (int64ToUInt32 w).toNat = w.toInt.toNat := by
  have hMlo : 1 ≤ maxReadLen.toInt := by simpa [Int64.le_iff_toInt_le] using hMaxLo
  have hMhi : maxReadLen.toInt ≤ 262144 := by simpa [Int64.le_iff_toInt_le] using hMaxHi
  have hR0 : 0 ≤ readSoFar.toInt := by simpa [Int64.le_iff_toInt_le] using hRead0
  have hRle : readSoFar.toInt ≤ maxBytes.toInt := by simpa [Int64.le_iff_toInt_le] using hReadLe
  have hMaxLt := maxBytes.toInt_lt
  have hRemEq : (maxBytes - readSoFar).toInt = maxBytes.toInt - readSoFar.toInt := int64_sub_exact (by omega) (by omega)
  dsimp only [postFixWant]
  by_cases hlt : maxBytes - readSoFar < maxReadLen
  · simp only [hlt, ↓reduceIte]
    have hltI : (maxBytes - readSoFar).toInt < maxReadLen.toInt := by simpa [Int64.lt_iff_toInt_lt] using hlt
    have hOne : (1 : Int64).toInt = 1 := rfl
    have hAddEq : ((maxBytes - readSoFar) + 1).toInt = (maxBytes - readSoFar).toInt + 1 := int64_add_exact (by omega) (by omega)
    exact ⟨by rw [Int64.le_iff_toInt_le, hOne, hAddEq]; omega,
           by rw [Int64.le_iff_toInt_le, hAddEq]; omega, by omega, int64ToUInt32_small (by omega) (by omega)⟩
  · simp only [hlt, ↓reduceIte]
    have hgeI : maxReadLen.toInt ≤ (maxBytes - readSoFar).toInt := by
      have : ¬((maxBytes - readSoFar).toInt < maxReadLen.toInt) := by simpa [Int64.lt_iff_toInt_lt] using hlt
      omega
    exact ⟨hMaxLo, Int64.le_refl _, by omega, int64ToUInt32_small (by omega) (by omega)⟩
theorem postFixExceedsBudget_exact (maxBytes readSoFar chunkLen : Int64)
    (hRead0 : (0 : Int64) ≤ readSoFar) (hReadLe : readSoFar ≤ maxBytes) :
    postFixExceedsBudget chunkLen (maxBytes - readSoFar) = true ↔ readSoFar.toInt + chunkLen.toInt > maxBytes.toInt := by
  have hR0 : 0 ≤ readSoFar.toInt := by simpa [Int64.le_iff_toInt_le] using hRead0
  have hRle : readSoFar.toInt ≤ maxBytes.toInt := by simpa [Int64.le_iff_toInt_le] using hReadLe
  have hMaxLt := maxBytes.toInt_lt
  have hRem := int64_sub_exact (a := maxBytes) (b := readSoFar) (by omega) (by omega)
  unfold postFixExceedsBudget; simp only [decide_eq_true_eq, Int64.lt_iff_toInt_lt, hRem]; omega

/-! ### 3. `fuzzy_patch` Line/EOL & Common Minimum Indent Algebra (`fuzzy_patch.go`) -/
structure TextLine where
  body : List Char
  eol : List Char
  indent : List Char
  trimmed : List Char
  deriving DecidableEq, Repr
def splitLeadingIndent : List Char → List Char × List Char
  | ' ' :: cs => let (i, t) := splitLeadingIndent cs; (' ' :: i, t)
  | '\t' :: cs => let (i, t) := splitLeadingIndent cs; ('\t' :: i, t) | cs => ([], cs)
def mkTextLine (body eol : List Char) : TextLine :=
  let (i, t) := splitLeadingIndent body; { body := body, eol := eol, indent := i, trimmed := t }
def splitTextLinesAux (revBody : List Char) : List Char → List TextLine
  | [] => if revBody.isEmpty then [] else [mkTextLine revBody.reverse []]
  | c :: rest => if c == '\n' then match revBody with
      | '\r' :: rb => mkTextLine rb.reverse ['\r', '\n'] :: splitTextLinesAux [] rest
      | _ => mkTextLine revBody.reverse ['\n'] :: splitTextLinesAux [] rest
    else splitTextLinesAux (c :: revBody) rest
def splitTextLines (s : List Char) : List TextLine := splitTextLinesAux [] s
private theorem splitTextLinesAux_nonlast_eol (s revBody : List Char) :
    ∀ (i : Nat) (hi : i + 1 < (splitTextLinesAux revBody s).length), ((splitTextLinesAux revBody s)[i]).eol ≠ [] := by
  induction s generalizing revBody with
  | nil => intro i hi; unfold splitTextLinesAux at hi; split at hi <;> simp at hi
  | cons c rest ih =>
    intro i hi; unfold splitTextLinesAux at hi ⊢
    by_cases hnl : c == '\n'
    · simp only [hnl, ↓reduceIte] at hi ⊢
      cases revBody with
      | nil => cases i with | zero => simp [mkTextLine] | succ j => simp only [List.getElem_cons_succ]; exact ih [] j (by simp at hi; omega)
      | cons r rb =>
        by_cases hcr : r = '\r'
        · subst hcr; cases i with | zero => simp [mkTextLine] | succ j => simp only [List.getElem_cons_succ]; exact ih [] j (by simp at hi; omega)
        · have hmat : (match r :: rb with | '\r' :: rb => mkTextLine rb.reverse ['\r', '\n'] :: splitTextLinesAux [] rest | _ => mkTextLine (r :: rb).reverse ['\n'] :: splitTextLinesAux [] rest) = mkTextLine (r :: rb).reverse ['\n'] :: splitTextLinesAux [] rest := by
            split <;> first | (rename_i h; injection h with h1; exact absurd h1 hcr) | rfl
          simp only [hmat] at hi ⊢; cases i with | zero => simp [mkTextLine] | succ j => simp only [List.getElem_cons_succ]; exact ih [] j (by simp at hi; omega)
    · simp only [hnl, Bool.false_eq_true, ↓reduceIte] at hi ⊢; exact ih (c :: revBody) i hi
/-- Proves pre-fix `fuzzy_patch.go` line 165 (`else { b.WriteString(defaultEOL) }`) is dead code. -/
theorem splitTextLines_nonlast_eol_nonempty (s : List Char) :
    ∀ (i : Nat) (hi : i + 1 < (splitTextLines s).length), ((splitTextLines s)[i]).eol ≠ [] := splitTextLinesAux_nonlast_eol s []
def firstNonEmptyIndent (lines : List TextLine) : List Char :=
  match lines.find? (fun l => !l.trimmed.isEmpty) with | some l => l.indent | none => match lines with | l :: _ => l.indent | [] => []
def commonPrefix : List Char → List Char → List Char
  | a :: as, b :: bs => if a == b then a :: commonPrefix as bs else [] | _, _ => []
def commonNonEmptyIndent (lines : List TextLine) : List Char :=
  match lines.filter (fun l => !l.trimmed.isEmpty) with
  | [] => [] | first :: rest => rest.foldl (fun acc (l : TextLine) => commonPrefix acc l.indent) first.indent
def stripBaseIndent (nl : TextLine) (base : List Char) : List Char :=
  if base.isEmpty then nl.body else if base.length ≤ nl.body.length && nl.body.take base.length == base then nl.body.drop base.length else nl.trimmed
def writeRawLines : List TextLine → List Char | [] => [] | l :: ls => l.body ++ l.eol ++ writeRawLines ls
def preFixWriteReindentedLines (matchedBase newBase defaultEOL trailingEOL : List Char) : List TextLine → List Char
  | [] => [] | [nl] => (if nl.trimmed.isEmpty then [] else matchedBase ++ stripBaseIndent nl newBase) ++ trailingEOL
  | nl :: rest => (if nl.trimmed.isEmpty then [] else matchedBase ++ stripBaseIndent nl newBase) ++
      (if nl.eol.isEmpty then defaultEOL else nl.eol) ++ preFixWriteReindentedLines matchedBase newBase defaultEOL trailingEOL rest
def postFixWriteReindentedLines (matchedBase newBase defaultEOL trailingEOL : List Char) : List TextLine → List Char
  | [] => [] | [nl] => (if nl.trimmed.isEmpty then [] else matchedBase ++ stripBaseIndent nl newBase) ++ trailingEOL
  | nl :: rest => (if nl.trimmed.isEmpty then [] else matchedBase ++ stripBaseIndent nl newBase) ++
      defaultEOL ++ postFixWriteReindentedLines matchedBase newBase defaultEOL trailingEOL rest
def postFixEmittedEOLs (defaultEOL trailingEOL : List Char) : List TextLine → List (List Char)
  | [] => [] | [_] => [trailingEOL] | _ :: rest => defaultEOL :: postFixEmittedEOLs defaultEOL trailingEOL rest
theorem counterexample_fuzzy_crlf_corruption :
    let newLines := splitTextLines "x\ny".toList
    preFixWriteReindentedLines [] [] "\r\n".toList "\r\n".toList newLines = "x\ny\r\n".toList ∧
    postFixWriteReindentedLines [] [] "\r\n".toList "\r\n".toList newLines = "x\r\ny\r\n".toList := ⟨by decide, by decide⟩
theorem counterexample_fuzzy_identity_dedent_corruption :
    let w := splitTextLines "        inner()\n    }\n".toList
    preFixWriteReindentedLines (firstNonEmptyIndent w) (firstNonEmptyIndent w) "\n".toList "\n".toList w = "        inner()\n        }\n".toList ∧
    postFixWriteReindentedLines (commonNonEmptyIndent w) (commonNonEmptyIndent w) "\n".toList "\n".toList w = "        inner()\n    }\n".toList := ⟨by decide, by decide⟩
theorem fuzzy_preserves_eol (lines : List TextLine) (e : List Char) : ∀ x ∈ postFixEmittedEOLs e e lines, x = e := by
  induction lines with
  | nil => intro _ hx; cases hx
  | cons _ ls ih =>
    cases ls with
    | nil => intro _ hx; simp [postFixEmittedEOLs] at hx; exact hx
    | cons _ _ => intro x hx; simp [postFixEmittedEOLs] at hx; rcases hx with rfl | hm; rfl; exact ih x hm
private theorem commonPrefix_left (a b : List Char) : commonPrefix a b <+: a := by
  induction a generalizing b with | nil => simp [commonPrefix] | cons x xs ih =>
  cases b with | nil => simp [commonPrefix] | cons y ys =>
  by_cases hxy : x = y
  · subst hxy; simp only [commonPrefix, beq_self_eq_true, ↓reduceIte]; rcases ih ys with ⟨r, hr⟩; exact ⟨r, by simp [hr]⟩
  · simp [commonPrefix, hxy]
private theorem commonPrefix_right (a b : List Char) : commonPrefix a b <+: b := by
  induction a generalizing b with | nil => simp [commonPrefix] | cons x xs ih =>
  cases b with | nil => simp [commonPrefix] | cons y ys =>
  by_cases hxy : x = y
  · subst hxy; simp only [commonPrefix, beq_self_eq_true, ↓reduceIte]; rcases ih ys with ⟨r, hr⟩; exact ⟨r, by simp [hr]⟩
  · simp [commonPrefix, hxy]
private theorem foldl_commonPrefix_prefix (rest : List TextLine) (acc : List Char) :
    rest.foldl (fun a (l : TextLine) => commonPrefix a l.indent) acc <+: acc ∧
    ∀ l ∈ rest, rest.foldl (fun a (l : TextLine) => commonPrefix a l.indent) acc <+: l.indent := by
  induction rest generalizing acc with
  | nil => exact ⟨List.prefix_refl _, fun _ h => nomatch h⟩
  | cons x xs ih =>
    simp only [List.foldl_cons]; have ⟨hacc, hmem⟩ := ih (commonPrefix acc x.indent)
    refine ⟨hacc.trans (commonPrefix_left acc x.indent), fun l hl => ?_⟩
    rcases List.mem_cons.mp hl with rfl | htail
    · exact hacc.trans (commonPrefix_right acc l.indent)
    · exact hmem l htail
theorem commonNonEmptyIndent_is_prefix (lines : List TextLine) (l : TextLine)
    (hmem : l ∈ lines) (hne : l.trimmed ≠ []) : commonNonEmptyIndent lines <+: l.indent := by
  have hfilt : l ∈ lines.filter (fun x => !x.trimmed.isEmpty) := by
    rw [List.mem_filter]; refine ⟨hmem, ?_⟩; cases ht : l.trimmed with | nil => exact absurd ht hne | cons _ _ => rfl
  unfold commonNonEmptyIndent
  cases hf : lines.filter (fun x => !x.trimmed.isEmpty) with | nil => rw [hf] at hfilt; cases hfilt | cons first rest =>
  rw [hf] at hfilt; rcases List.mem_cons.mp hfilt with rfl | htail
  · exact (foldl_commonPrefix_prefix rest l.indent).1
  · exact (foldl_commonPrefix_prefix rest first.indent).2 l htail
private theorem reindent_line_identity (l : TextLine) (base : List Char)
    (hbody : l.body = l.indent ++ l.trimmed) (hpfx : base <+: l.indent) : base ++ stripBaseIndent l base = l.body := by
  rcases hpfx with ⟨rest, hrest⟩; have hbp : base ++ (rest ++ l.trimmed) = l.body := by rw [← List.append_assoc, hrest, hbody]
  unfold stripBaseIndent; by_cases hemp : base.isEmpty
  · have hb : base = [] := by cases base <;> simp at hemp ⊢
    subst hb; simp
  · have hlen : base.length ≤ l.body.length := by rw [← hbp]; simp
    have htake : l.body.take base.length = base := by rw [← hbp]; exact List.take_left
    have hdrop : l.body.drop base.length = rest ++ l.trimmed := by rw [← hbp]; exact List.drop_left
    simp only [hemp, Bool.false_eq_true, ↓reduceIte, hlen, htake, beq_self_eq_true, hdrop]; exact hbp
private theorem postFixWrite_aux (base defaultEOL trailingEOL : List Char) (ws : List TextLine)
    (hwf : ∀ l ∈ ws, l.body = l.indent ++ l.trimmed ∧ (l.trimmed = [] → l.body = []) ∧ (l.trimmed ≠ [] → base <+: l.indent))
    (heol : ∀ (i : Nat) (hi : i < ws.length), (ws[i]).eol = if i + 1 < ws.length then defaultEOL else trailingEOL) :
    postFixWriteReindentedLines base base defaultEOL trailingEOL ws = writeRawLines ws := by
  induction ws with
  | nil => rfl
  | cons l rest ih =>
    have ⟨hbody, hempBody, hpfx⟩ := hwf l (List.mem_cons_self ..)
    have hline : (if l.trimmed.isEmpty then [] else base ++ stripBaseIndent l base) = l.body := by
      cases ht : l.trimmed with
      | nil => simp [hempBody ht]
      | cons _ _ => simp only [List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte]; exact reindent_line_identity l base hbody (hpfx (by simp [ht]))
    cases rest with
    | nil =>
      have hlEol : l.eol = trailingEOL := by simpa using heol 0 (by simp)
      unfold postFixWriteReindentedLines writeRawLines; rw [hline, hlEol]; simp [writeRawLines]
    | cons l2 tl =>
      have hlEol : l.eol = defaultEOL := by
        have h0 := heol 0 (by simp); simp only [List.getElem_cons_zero, List.length_cons] at h0
        simpa [show 0 + 1 < tl.length + 1 + 1 by omega] using h0
      have ihEq := ih (fun x hx => hwf x (List.mem_cons_of_mem _ hx)) (fun j hj => by
        have hj1 := heol (j + 1) (by simp only [List.length_cons] at hj ⊢; omega)
        simp only [List.getElem_cons_succ, List.length_cons] at hj1
        simpa [show (j + 1 + 1 < tl.length + 1 + 1) ↔ (j + 1 < (l2 :: tl).length) by simp] using hj1)
      unfold postFixWriteReindentedLines writeRawLines; rw [hline, hlEol, ihEq]
theorem fuzzy_identity_preserves (window : List TextLine) (defaultEOL trailingEOL : List Char)
    (hwf : ∀ l ∈ window, l.body = l.indent ++ l.trimmed ∧ (l.trimmed = [] → l.body = []))
    (heol : ∀ (i : Nat) (hi : i < window.length), (window[i]).eol = if i + 1 < window.length then defaultEOL else trailingEOL) :
    let b := commonNonEmptyIndent window
    postFixWriteReindentedLines b b defaultEOL trailingEOL window = writeRawLines window :=
  postFixWrite_aux (commonNonEmptyIndent window) defaultEOL trailingEOL window
    (fun l hl => ⟨(hwf l hl).1, (hwf l hl).2, commonNonEmptyIndent_is_prefix window l hl⟩) heol

/-! ### 4. Persistent Local Symlink-Graph Containment & `Chtimes` Bottom-Up Order -/
structure SymBinding where
  link : List String
  target : List String
  deriving DecidableEq, Repr
def validateSingleTarget : Nat → List String → Bool
  | _, [] => true | d, "." :: rest => validateSingleTarget d rest
  | 0, ".." :: _ => false | d + 1, ".." :: rest => validateSingleTarget d rest | d, _ :: rest => validateSingleTarget (d + 1) rest
def lookupSym (G : List SymBinding) (rel : List String) : Option (List String) := (G.find? (fun b => b.link == rel)).map (·.target)
def resolveInGraph (G : List SymBinding) : Nat → List String → List String → Option (List String)
  | _, cur, [] => some cur | 0, _, _ :: _ => none
  | fuel + 1, cur, "." :: rest => resolveInGraph G fuel cur rest
  | _ + 1, [], ".." :: _ => none | fuel + 1, cur, ".." :: rest => resolveInGraph G fuel cur.dropLast rest
  | fuel + 1, cur, seg :: rest => match lookupSym G (cur ++ [seg]) with
    | none => resolveInGraph G fuel (cur ++ [seg]) rest | some tgt => resolveInGraph G fuel cur (tgt ++ rest)
def mergeSymlinkGraph (existing planned : List SymBinding) : List SymBinding :=
  existing.filter (fun e => !planned.any (fun p => p.link == e.link)) ++ planned
def postFixPersistentValidate (existing planned : List SymBinding) (fuel : Nat) : Bool :=
  let merged := mergeSymlinkGraph existing planned
  merged.all (fun b => (resolveInGraph merged fuel b.link.dropLast b.target).isSome)
def symSub : SymBinding := { link := ["a", "sub"], target := [".."] }
def symEsc : SymBinding := { link := ["a", "escape"], target := ["sub", "..", "etc", "passwd"] }
theorem counterexample_two_step_symlink_escape :
    validateSingleTarget (symSub.link.length - 1) symSub.target = true ∧
    validateSingleTarget (symEsc.link.length - 1) symEsc.target = true ∧
    resolveInGraph [symSub, symEsc] 10 symEsc.link.dropLast symEsc.target = none ∧
    postFixPersistentValidate [symSub] [symEsc] 10 = false := ⟨by decide, by decide, by decide, by decide⟩
theorem postFix_persistent_symlink_contained (existing planned : List SymBinding) (fuel : Nat)
    (h : postFixPersistentValidate existing planned fuel = true) :
    let merged := mergeSymlinkGraph existing planned
    ∀ b ∈ merged, (resolveInGraph merged fuel b.link.dropLast b.target).isSome = true := by
  intro merged b hb; unfold postFixPersistentValidate at h; exact (List.all_eq_true.mp h) b hb
def preFixSlashCount (p : List Char) : Nat := p.count '/'
def postFixRemoteDepth (segs : List String) : Nat := segs.length
def postFixCmpBottomUp (a b : List String) : Ordering :=
  match compare (postFixRemoteDepth b) (postFixRemoteDepth a) with | .eq => compare a b | ord => ord
theorem counterexample_slash_count_ties_root_with_child :
    preFixSlashCount "/".toList = preFixSlashCount "/a".toList ∧ compare "/" "/a" = .lt := ⟨by decide, by decide⟩
theorem chtimes_child_before_parent (parent extra : List String) (hne : extra ≠ []) :
    postFixCmpBottomUp (parent ++ extra) parent = .lt := by
  have hgt : parent.length < (parent ++ extra).length := by cases extra with | nil => exact absurd rfl hne | cons _ _ => simp
  have hcmp : compare (postFixRemoteDepth parent) (postFixRemoteDepth (parent ++ extra)) = .lt := Nat.compare_eq_lt.mpr hgt
  unfold postFixCmpBottomUp; simp [hcmp]

end XOps.TransferPatch

/-! ### 5. Axiom Cleanliness Audit -/
#print axioms XOps.TransferPatch.counterexample_sftp_v3_case_only_self_delete
#print axioms XOps.TransferPatch.counterexample_sftp_v3_alias_self_delete
#print axioms XOps.TransferPatch.rename_no_self_delete
#print axioms XOps.TransferPatch.counterexample_win_subtree_case_miss
#print axioms XOps.TransferPatch.win_subtree_overlap_catches_case_variants
#print axioms XOps.TransferPatch.counterexample_maxint64_read_overflow_zero
#print axioms XOps.TransferPatch.counterexample_limitreader_maxint64_overflow
#print axioms XOps.TransferPatch.postFixWant_no_overflow_exact
#print axioms XOps.TransferPatch.postFixExceedsBudget_exact
#print axioms XOps.TransferPatch.splitTextLines_nonlast_eol_nonempty
#print axioms XOps.TransferPatch.counterexample_fuzzy_crlf_corruption
#print axioms XOps.TransferPatch.counterexample_fuzzy_identity_dedent_corruption
#print axioms XOps.TransferPatch.fuzzy_preserves_eol
#print axioms XOps.TransferPatch.commonNonEmptyIndent_is_prefix
#print axioms XOps.TransferPatch.fuzzy_identity_preserves
#print axioms XOps.TransferPatch.counterexample_two_step_symlink_escape
#print axioms XOps.TransferPatch.postFix_persistent_symlink_contained
#print axioms XOps.TransferPatch.counterexample_slash_count_ties_root_with_child
#print axioms XOps.TransferPatch.chtimes_child_before_parent
