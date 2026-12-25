/-!
  specs/lean/ExecSecurity.lean
  Standalone Lean 4 formal falsification & soundness spec for XOps v2 Slice 3E:
  `core/domain/execution/{render,render_shells,quote}.go`, `core/domain/security/{redact,terminal_strip,escalation}.go`.
  Verify with: `lean specs/lean/ExecSecurity.lean`
-/
namespace XOps.ExecSecurity

/-! ### 1. Windows `cmd.exe` Outer Quote-Parity Escaping (`execution/render.go`) -/
def isCmdMeta (c : Char) : Bool :=
  c == '^' || c == '"' || c == '&' || c == '|' || c == '<' || c == '>' || c == '(' || c == ')'
def isCmdSplitOp (c : Char) : Bool :=
  c == '&' || c == '|' || c == '<' || c == '>' || c == '(' || c == ')'
/-- Independent outer `cmd.exe` Phase-2 tokenizer: tracks quote parity, unescapes `^c`
    when `inQuote = false`, and splits commands on unquoted unescaped `& | < > ( )`. -/
def cmdOuterAux (cs : List Char) (inQuote : Bool) (cur : List Char) : List (List Char) :=
  match cs with
  | [] => [cur.reverse]
  | c :: rest =>
      if inQuote then if c == '"' then cmdOuterAux rest false ('"' :: cur) else cmdOuterAux rest true (c :: cur)
      else if c == '^' then match rest with | [] => [cur.reverse] | c2 :: r2 => cmdOuterAux r2 false (c2 :: cur)
      else if c == '"' then cmdOuterAux rest true ('"' :: cur)
      else if isCmdSplitOp c then cur.reverse :: cmdOuterAux rest false []
      else cmdOuterAux rest false (c :: cur)
def cmdOuterParse (s : List Char) : List (List Char) := cmdOuterAux s false []
def cmdPrefix : List Char := "cmd.exe /d /s /c ".toList
def preFixCmdWrap (body : List Char) : List Char := cmdPrefix ++ ['"'] ++ body ++ ['"']
def escapeCmdOuter : List Char → List Char
  | [] => []
  | c :: rest => if isCmdMeta c then '^' :: c :: escapeCmdOuter rest else c :: escapeCmdOuter rest
def postFixCmdWrap (body : List Char) : List Char :=
  cmdPrefix ++ ['^', '"'] ++ escapeCmdOuter body ++ ['^', '"']

theorem cmd_quote_parity_injection :
    (cmdOuterParse (preFixCmdWrap "echo \"a&b\"".toList)).length > 1 := by decide

private theorem not_cmdMeta_parts (c : Char) (h : isCmdMeta c = false) :
    (c == '^') = false ∧ (c == '"') = false ∧ isCmdSplitOp c = false := by
  unfold isCmdMeta at h; unfold isCmdSplitOp; revert h
  cases c == '^' <;> cases c == '"' <;> cases c == '&' <;> cases c == '|' <;>
  cases c == '<' <;> cases c == '>' <;> cases c == '(' <;> cases c == ')' <;> decide

private theorem cmdOuterAux_plain (pfx tail acc : List Char) (hp : ∀ c ∈ pfx, isCmdMeta c = false) :
    cmdOuterAux (pfx ++ tail) false acc = cmdOuterAux tail false (pfx.reverse ++ acc) := by
  induction pfx generalizing acc with
  | nil => simp
  | cons c cs ih =>
    have hc := not_cmdMeta_parts c (hp c List.mem_cons_self)
    rw [List.cons_append, cmdOuterAux.eq_def]; simp only [Bool.false_eq_true, ↓reduceIte, hc.1, hc.2.1, hc.2.2]
    rw [ih (c :: acc) (fun x hx => hp x (List.mem_cons_of_mem c hx))]; simp [List.reverse_cons, List.append_assoc]

private theorem cmdOuterAux_escape (body tail acc : List Char) :
    cmdOuterAux (escapeCmdOuter body ++ tail) false acc = cmdOuterAux tail false (body.reverse ++ acc) := by
  induction body generalizing acc with
  | nil => simp [escapeCmdOuter]
  | cons c rest ih =>
    unfold escapeCmdOuter; cases hm : isCmdMeta c
    · have hc := not_cmdMeta_parts c hm
      simp only [Bool.false_eq_true, ↓reduceIte, List.cons_append]
      rw [cmdOuterAux.eq_def]; simp only [Bool.false_eq_true, ↓reduceIte, hc.1, hc.2.1, hc.2.2]
      rw [ih (c :: acc)]; simp [List.reverse_cons, List.append_assoc]
    · simp only [↓reduceIte, List.cons_append]
      rw [cmdOuterAux.eq_def]; simp only [Bool.false_eq_true, ↓reduceIte, beq_self_eq_true]
      rw [ih (c :: acc)]; simp [List.reverse_cons, List.append_assoc]

theorem cmd_wrap_preserves_single_command (body : List Char) :
    cmdOuterParse (postFixCmdWrap body) = [cmdPrefix ++ ['"'] ++ body ++ ['"']] := by
  unfold cmdOuterParse postFixCmdWrap
  have hp : ∀ c ∈ cmdPrefix, isCmdMeta c = false := by decide
  rw [List.append_assoc, List.append_assoc, cmdOuterAux_plain cmdPrefix _ [] hp]
  rw [List.cons_append, List.cons_append, List.nil_append, cmdOuterAux.eq_def]
  simp only [Bool.false_eq_true, ↓reduceIte, beq_self_eq_true]
  rw [cmdOuterAux_escape body ['^', '"'], cmdOuterAux.eq_def]
  simp only [Bool.false_eq_true, ↓reduceIte, beq_self_eq_true]
  rw [cmdOuterAux.eq_def]; simp [List.reverse_append, List.reverse_cons, List.append_assoc]

/-! ### 2. POSIX / Fish `cd -- -` Literal WorkDir (`execution/{render,render_shells}.go`) -/
inductive CdTarget where | oldpwd | literal (path : String) deriving DecidableEq, Repr
def evalPOSIXCd (operand : String) : CdTarget := if operand == "-" then .oldpwd else .literal operand
def preFixPOSIXWorkDir (wd : String) : String := wd
def postFixPOSIXWorkDir (wd : String) : String := if wd == "-" then "./-" else wd

theorem posix_cd_dash_oldpwd : evalPOSIXCd (preFixPOSIXWorkDir "-") = .oldpwd := by decide

theorem posix_cd_literal (wd : String) :
    ∃ p, evalPOSIXCd (postFixPOSIXWorkDir wd) = .literal p ∧ (wd = "-" → p = "./-") ∧ (wd ≠ "-" → p = wd) := by
  unfold evalPOSIXCd postFixPOSIXWorkDir
  by_cases h : wd = "-"
  · subst h; exact ⟨"./-", by decide, fun _ => rfl, fun hne => absurd rfl hne⟩
  · have hb : (wd == "-") = false := beq_false_of_ne h
    exact ⟨wd, by simp [hb], fun he => absurd he h, fun _ => rfl⟩

/-! ### 3. `RedactInlineSecrets` Idempotence & Non-Leakage (`security/redact.go`) -/
def redactedTok : List Char := "[REDACTED]".toList
def preFixStop (c : Char) : Bool :=
  c.toNat ≤ 0x20 || c == '\'' || c == '"' || c == ';' || c == '&' ||
  c == '|' || c == ')' || c == ',' || c == '}' || c == ']' || c == '#'
def postFixStop (c : Char) : Bool :=
  c.toNat ≤ 0x20 || c == '\'' || c == '"' || c == ';' || c == '&' ||
  c == '|' || c == ')' || c == ',' || c == '}'
def scanUnquoted (stop : Char → Bool) (cs : List Char) : List Char × List Char :=
  match cs with
  | [] => ([], [])
  | c :: rest => if stop c then ([], c :: rest) else let p := scanUnquoted stop rest; (c :: p.1, p.2)
def redactKVWith (stop : Char → Bool) (pfx valTail : List Char) : List Char :=
  let p := scanUnquoted stop valTail; if p.1.isEmpty then pfx ++ p.2 else pfx ++ redactedTok ++ p.2

theorem redact_non_idempotent :
    let pass1 := redactKVWith preFixStop "password=".toList "foo".toList
    pass1 ≠ redactKVWith preFixStop "password=".toList (pass1.drop 9) := by decide
theorem redact_hash_tail_leak :
    redactKVWith preFixStop "PGPASSWORD=".toList "abc#secret".toList =
      "PGPASSWORD=[REDACTED]#secret".toList := by decide

def quoteSQBody (esc : List Char) : List Char → List Char
  | [] => []
  | c :: rest => if c == '\'' then esc ++ quoteSQBody esc rest else c :: quoteSQBody esc rest
def quotePOSIX (s : List Char) : List Char := '\'' :: (quoteSQBody ['\'', '\\', '\'', '\''] s ++ ['\''])
def quotePowerShell (s : List Char) : List Char := '\'' :: (quoteSQBody ['\'', '\''] s ++ ['\''])
def preFixScanSQTail (cs : List Char) : List Char × List Char :=
  match cs with
  | [] => ([], [])
  | c :: rest => if c == '\'' then (['\''], rest) else let p := preFixScanSQTail rest; (c :: p.1, p.2)
def preFixScanSQ : List Char → List Char × List Char
  | '\'' :: rest => let p := preFixScanSQTail rest; ('\'' :: p.1, p.2) | cs => ([], cs)
def postFixScanSQTail (cs : List Char) : List Char × List Char :=
  match cs with
  | [] => ([], [])
  | c :: rest =>
      if c == '\'' then match rest with
        | '\\' :: '\'' :: '\'' :: r2 => let p := postFixScanSQTail r2; ('\'' :: '\\' :: '\'' :: '\'' :: p.1, p.2)
        | '\'' :: r2 => let p := postFixScanSQTail r2; ('\'' :: '\'' :: p.1, p.2)
        | _ => (['\''], rest)
      else let p := postFixScanSQTail rest; (c :: p.1, p.2)
def postFixScanSQ : List Char → List Char × List Char
  | '\'' :: rest => let p := postFixScanSQTail rest; ('\'' :: p.1, p.2) | cs => ([], cs)

theorem redact_posix_quote_tail_leak :
    (preFixScanSQ (quotePOSIX "a'secret".toList)).2 ≠ [] := by decide

def noQuoteOrBS : List Char → Prop | [] => True | c :: _ => c ≠ '\'' ∧ c ≠ '\\'
def tailStop : List Char → Prop | [] => True | c :: _ => postFixStop c = true
def isAfterValueBoundary : List Char → Prop | [] => True | c :: _ => postFixStop c = true ∧ c ≠ '\''

private theorem postFixScanSQTail_body (esc : List Char)
    (hesc : esc = ['\'', '\\', '\'', '\''] ∨ esc = ['\'', '\'']) (s rest : List Char) (hrest : noQuoteOrBS rest) :
    postFixScanSQTail (quoteSQBody esc s ++ '\'' :: rest) = (quoteSQBody esc s ++ ['\''], rest) := by
  induction s with
  | nil =>
    rw [quoteSQBody, List.nil_append, postFixScanSQTail.eq_def]; simp only [beq_self_eq_true, ↓reduceIte]
    cases rest with
    | nil => rfl
    | cons r rs =>
      obtain ⟨h1, h2⟩ := hrest; split
      · rename_i heq; exact absurd (List.cons.inj heq).1 h2
      · rename_i heq; exact absurd (List.cons.inj heq).1 h1
      · rfl
  | cons c cs ih =>
    unfold quoteSQBody; cases h : c == '\''
    · simp only [Bool.false_eq_true, ↓reduceIte, List.cons_append]
      rw [postFixScanSQTail.eq_def]; simp only [h, Bool.false_eq_true, ↓reduceIte, ih]
    · rcases hesc with rfl | rfl <;>
      · simp only [↓reduceIte, List.cons_append, List.nil_append]; rw [postFixScanSQTail.eq_def]; simp only [beq_self_eq_true, ↓reduceIte, ih]

theorem postFixScanSQ_posix_complete (s rest : List Char) (hrest : noQuoteOrBS rest) :
    postFixScanSQ (quotePOSIX s ++ rest) = (quotePOSIX s, rest) := by
  unfold quotePOSIX; rw [List.cons_append, postFixScanSQ, List.append_assoc, List.singleton_append, postFixScanSQTail_body _ (Or.inl rfl) s rest hrest]

theorem postFixScanSQ_ps_complete (s rest : List Char) (hrest : noQuoteOrBS rest) :
    postFixScanSQ (quotePowerShell s ++ rest) = (quotePowerShell s, rest) := by
  unfold quotePowerShell; rw [List.cons_append, postFixScanSQ, List.append_assoc, List.singleton_append, postFixScanSQTail_body _ (Or.inr rfl) s rest hrest]

def isWrapper (tok : List Char) : Bool :=
  ["sudo", "doas", "env", "nohup", "time", "command", "exec", "export"].any (·.toList == tok)
def wrapperTakesArg (wrapper flag : List Char) : Bool :=
  (wrapper == "sudo".toList && ["-u", "-g", "-p"].any (·.toList == flag)) ||
  (wrapper == "doas".toList && ["-u", "-C"].any (·.toList == flag)) ||
  (wrapper == "env".toList  && ["-u", "-C", "-S"].any (·.toList == flag))
def isFlagTok : List Char → Bool | '-' :: _ => true | _ => false
def preFixTrackCmd : List (List Char) → Option (List Char)
  | [] => none | tok :: rest => if isWrapper tok then preFixTrackCmd rest else some tok
def postFixTrackCmd : Option (List Char) → Bool → List (List Char) → Option (List Char)
  | _, _, [] => none | w, true, _ :: rest => postFixTrackCmd w false rest
  | some w, false, tok :: rest =>
      if tok == "--".toList then postFixTrackCmd none false rest
      else if wrapperTakesArg w tok then postFixTrackCmd (some w) true rest
      else if isFlagTok tok then postFixTrackCmd (some w) false rest
      else if isWrapper tok then postFixTrackCmd (some tok) false rest else some tok
  | none, false, tok :: rest => if isWrapper tok then postFixTrackCmd (some tok) false rest else some tok
theorem redact_wrapper_flag_leak :
    let cmd := ["sudo", "-u", "root", "sshpass", "-p", "SECRET"].map String.toList
    preFixTrackCmd cmd ≠ some "sshpass".toList ∧ postFixTrackCmd none false cmd = some "sshpass".toList := by decide

def scanValuePost : List Char → List Char × List Char
  | '\'' :: rest => let q := postFixScanSQTail rest; let u := scanUnquoted postFixStop q.2; ('\'' :: (q.1 ++ u.1), u.2)
  | cs => scanUnquoted postFixStop cs
def redactKVPost (pfx valTail : List Char) : List Char :=
  let p := scanValuePost valTail; if p.1.isEmpty then pfx ++ p.2 else pfx ++ redactedTok ++ p.2

private theorem scanUnquoted_tail_stop (cs : List Char) : tailStop (scanUnquoted postFixStop cs).2 := by
  induction cs with
  | nil => trivial
  | cons a as ih => rw [scanUnquoted.eq_def]; cases ha : postFixStop a <;> simp only [ha, Bool.false_eq_true, ↓reduceIte]; exact ih; exact ha
private theorem scanUnquoted_plain (cs rest : List Char) (hcs : ∀ c ∈ cs, postFixStop c = false) (hrest : tailStop rest) :
    scanUnquoted postFixStop (cs ++ rest) = (cs, rest) := by
  induction cs with
  | nil => cases rest with | nil => rfl | cons r rs => rw [List.nil_append, scanUnquoted.eq_def]; simp [show postFixStop r = true from hrest]
  | cons a as ih =>
    rw [List.cons_append, scanUnquoted.eq_def]
    simp only [hcs a List.mem_cons_self, Bool.false_eq_true, ↓reduceIte, ih (fun x hx => hcs x (List.mem_cons_of_mem a hx))]
private theorem scanValuePost_nonquote (a : Char) (as : List Char) (hq : a ≠ '\'') :
    scanValuePost (a :: as) = scanUnquoted postFixStop (a :: as) := by
  unfold scanValuePost; split
  · rename_i _ heq; exact absurd (List.cons.inj heq).1 hq
  · rfl
private theorem redactKVPost_redacted (pfx rest : List Char) (hrest : tailStop rest) :
    redactKVPost pfx (redactedTok ++ rest) = pfx ++ redactedTok ++ rest := by
  have hsv : scanValuePost (redactedTok ++ rest) = (redactedTok, rest) := scanUnquoted_plain redactedTok rest (by decide) hrest
  have hne : redactedTok.isEmpty = false := by decide
  unfold redactKVPost; rw [hsv]; simp [hne]

theorem redact_idempotent (pfx valTail : List Char) :
    let once := redactKVPost pfx valTail
    redactKVPost pfx (once.drop pfx.length) = once := by
  dsimp only; cases valTail with
  | nil => simp [redactKVPost, scanValuePost, scanUnquoted]
  | cons a as =>
    by_cases hq : a = '\''
    · subst hq; have htail := scanUnquoted_tail_stop (postFixScanSQTail as).2
      have h1 : redactKVPost pfx ('\'' :: as) = pfx ++ redactedTok ++ (scanUnquoted postFixStop (postFixScanSQTail as).2).2 := by
        simp [redactKVPost, scanValuePost]
      rw [h1, List.append_assoc, List.drop_left, redactKVPost_redacted pfx _ htail, List.append_assoc]
    · have hEq := scanValuePost_nonquote a as hq; have htail := scanUnquoted_tail_stop (a :: as)
      cases hs : scanUnquoted postFixStop (a :: as) with
      | mk v t =>
        rw [hs] at htail; dsimp only at htail; cases v with
        | nil =>
          have ht : t = a :: as := by
            rw [scanUnquoted.eq_def] at hs; cases ha : postFixStop a <;> simp [ha] at hs; exact hs.symm
          subst ht; simp [redactKVPost, hEq, hs]
        | cons _ _ =>
          have h1 : redactKVPost pfx (a :: as) = pfx ++ redactedTok ++ t := by simp [redactKVPost, hEq, hs]
          rw [h1, List.append_assoc, List.drop_left, redactKVPost_redacted pfx t htail, List.append_assoc]

theorem redact_no_secret_leak (pfx s rest : List Char) (hrest : isAfterValueBoundary rest) :
    (s ≠ [] → (∀ c ∈ s, postFixStop c = false) → redactKVPost pfx (s ++ rest) = pfx ++ redactedTok ++ rest) ∧
    redactKVPost pfx (quotePOSIX s ++ rest) = pfx ++ redactedTok ++ rest ∧
    redactKVPost pfx (quotePowerShell s ++ rest) = pfx ++ redactedTok ++ rest := by
  have hStop : tailStop rest := by cases rest with | nil => trivial | cons _ _ => exact hrest.1
  have hNoQ : noQuoteOrBS rest := by
    cases rest with | nil => trivial | cons c _ => exact ⟨hrest.2, fun hb => by subst hb; cases hrest.1⟩
  have hScanRest : scanUnquoted postFixStop rest = ([], rest) := scanUnquoted_plain [] rest (fun _ hc => nomatch hc) hStop
  refine ⟨?_, ?_, ?_⟩
  · intro hne hplain; cases s with
    | nil => exact absurd rfl hne
    | cons a as =>
      have haq : a ≠ '\'' := fun he => by have ha := hplain a List.mem_cons_self; subst he; cases ha
      unfold redactKVPost; rw [List.cons_append, scanValuePost_nonquote a (as ++ rest) haq, ← List.cons_append, scanUnquoted_plain (a :: as) rest hplain hStop]; simp
  · unfold redactKVPost quotePOSIX; rw [List.cons_append, List.append_assoc, List.singleton_append]
    simp [scanValuePost, postFixScanSQTail_body _ (Or.inl rfl) s rest hNoQ, hScanRest]
  · unfold redactKVPost quotePowerShell; rw [List.cons_append, List.append_assoc, List.singleton_append]
    simp [scanValuePost, postFixScanSQTail_body _ (Or.inr rfl) s rest hNoQ, hScanRest]

/-! ### 4. `StripTerminalEscapes` Bounds & VT500 CSI Soundness (`security/terminal_strip.go`) -/
def isSpacePostFix (c : Char) : Bool :=
  c == ' ' || c == '\t' || c == '\n' || c == '\r' || c.toNat == 0x3000 || c.toNat == 0x00A0
def isForbiddenOut (c : Char) : Bool :=
  c.toNat < 0x20 || c.toNat == 0x7F || (0x80 ≤ c.toNat && c.toNat ≤ 0x9F)
def utf8Len (c : Char) : Nat :=
  let n := c.toNat; if n < 0x80 then 1 else if n < 0x800 then 2 else if n < 0x10000 then 3 else 4
def bytesLen : List Char → Nat | [] => 0 | c :: cs => utf8Len c + bytesLen cs
def preFixSkipCSI : List Char → List Char
  | [] => []
  | c :: rest => let n := c.toNat; if 0x40 ≤ n && n ≤ 0x7E then rest else if n < 0x20 || n > 0x3F then c :: rest else preFixSkipCSI rest
def postFixSkipCSI : List Char → List Char
  | [] => []
  | c :: rest =>
      let n := c.toNat
      if 0x40 ≤ n && n ≤ 0x7E then rest else if n == 0x18 || n == 0x1A then rest
      else if n == 0x1B || n ≥ 0x80 then c :: rest else postFixSkipCSI rest

theorem strip_csi_del_leak_bug :
    preFixSkipCSI ['3', '1', Char.ofNat 0x7F, 'm', 'H'] = [Char.ofNat 0x7F, 'm', 'H'] ∧
    postFixSkipCSI ['3', '1', Char.ofNat 0x7F, 'm', 'H'] = ['H'] := by decide

def postFixStripFuel (collapse : Bool) (maxB : Nat) :
    Nat → List Char → Bool → List Char → Nat → List Char
  | 0, _, _, acc, _ | _ + 1, [], _, acc, _ => acc.reverse
  | fuel + 1, c :: rest, prevSp, acc, used =>
      if maxB > 0 && used ≥ maxB then acc.reverse
      else if c.toNat == 0x1B then match rest with
        | '[' :: csiRest => postFixStripFuel collapse maxB fuel (postFixSkipCSI csiRest) prevSp acc used
        | _ => postFixStripFuel collapse maxB fuel rest prevSp acc used
      else if collapse && isSpacePostFix c then
        if prevSp then postFixStripFuel collapse maxB fuel rest true acc used
        else if maxB > 0 && used + 1 > maxB then acc.reverse
        else postFixStripFuel collapse maxB fuel rest true (' ' :: acc) (used + 1)
      else if isForbiddenOut c then postFixStripFuel collapse maxB fuel rest prevSp acc used
      else let sz := utf8Len c; if maxB > 0 && used + sz > maxB then acc.reverse
        else postFixStripFuel collapse maxB fuel rest false (c :: acc) (used + sz)
def postFixStrip (cs : List Char) (collapse : Bool) (maxBytes : Int) : List Char :=
  if maxBytes < 0 then [] else postFixStripFuel collapse maxBytes.toNat cs.length cs true [] 0

theorem strip_unicode_space_fixed :
    postFixStrip [Char.ofNat 0x3000, 'a', 'b', 'c'] true 3 = "abc".toList := by decide

private theorem bytesLen_append (a b : List Char) : bytesLen (a ++ b) = bytesLen a + bytesLen b := by
  induction a with | nil => simp [bytesLen] | cons x xs ih => simp [bytesLen, ih, Nat.add_assoc]
private theorem bytesLen_reverse (a : List Char) : bytesLen a.reverse = bytesLen a := by
  induction a with | nil => rfl | cons x xs ih => simp [List.reverse_cons, bytesLen_append, bytesLen, ih, Nat.add_comm]

private theorem postFixStripFuel_sound (collapse : Bool) (maxB : Nat) :
    ∀ (fuel : Nat) (cs acc : List Char) (prevSp : Bool) (used : Nat),
    bytesLen acc = used → (maxB > 0 → used ≤ maxB) → (∀ c ∈ acc, isForbiddenOut c = false) →
    let out := postFixStripFuel collapse maxB fuel cs prevSp acc used
    (maxB > 0 → bytesLen out ≤ maxB) ∧ (∀ c ∈ out, isForbiddenOut c = false)
  | 0, _, acc, _, used, hu, hb, hc | _ + 1, [], acc, _, used, hu, hb, hc =>
      ⟨fun hm => by rw [postFixStripFuel, bytesLen_reverse, hu]; exact hb hm, fun x hx => hc x (List.mem_reverse.mp hx)⟩
  | fuel + 1, c :: rest, acc, prevSp, used, hu, hb, hc => by
      dsimp only [postFixStripFuel]; split
      · exact ⟨fun hm => by rw [bytesLen_reverse, hu]; exact hb hm, fun x hx => hc x (List.mem_reverse.mp hx)⟩
      · split
        · split <;> exact postFixStripFuel_sound collapse maxB fuel _ acc prevSp used hu hb hc
        · split
          · split
            · exact postFixStripFuel_sound collapse maxB fuel rest acc true used hu hb hc
            · split
              · exact ⟨fun hm => by rw [bytesLen_reverse, hu]; exact hb hm, fun x hx => hc x (List.mem_reverse.mp hx)⟩
              · rename_i hnot
                refine postFixStripFuel_sound collapse maxB fuel rest (' ' :: acc) true (used + 1) ?_ ?_ ?_
                · simp [bytesLen, utf8Len, hu]; omega
                · intro hm; simp only [Bool.and_eq_true, decide_eq_true_eq] at hnot; omega
                · intro x hx; cases List.mem_cons.mp hx with | inl h => subst h; decide | inr h => exact hc x h
          · split
            · exact postFixStripFuel_sound collapse maxB fuel rest acc prevSp used hu hb hc
            · rename_i hnotforb; split
              · exact ⟨fun hm => by rw [bytesLen_reverse, hu]; exact hb hm, fun x hx => hc x (List.mem_reverse.mp hx)⟩
              · rename_i hnot
                refine postFixStripFuel_sound collapse maxB fuel rest (c :: acc) false (used + utf8Len c) ?_ ?_ ?_
                · simp [bytesLen, hu]; omega
                · intro hm; simp only [Bool.and_eq_true, decide_eq_true_eq] at hnot; omega
                · intro x hx; cases List.mem_cons.mp hx with
                  | inl h => subst h; exact Bool.eq_false_iff.mpr hnotforb | inr h => exact hc x h

theorem strip_valid_and_bounded (cs : List Char) (collapse : Bool) (maxBytes : Int) :
    let out := postFixStrip cs collapse maxBytes
    (maxBytes < 0 → out = []) ∧ (maxBytes > 0 → bytesLen out ≤ maxBytes.toNat) ∧
    (∀ c ∈ out, isForbiddenOut c = false) := by
  dsimp only; unfold postFixStrip; split
  · rename_i hneg; exact ⟨fun _ => rfl, fun hpos => by omega, fun _ hx => absurd hx List.not_mem_nil⟩
  · rename_i hneg
    have h := postFixStripFuel_sound collapse maxBytes.toNat cs.length cs [] true 0 rfl (fun _ => Nat.zero_le _) (fun _ hc => absurd hc List.not_mem_nil)
    exact ⟨fun hn => absurd hn hneg, fun hpos => h.1 (by omega), h.2⟩

/-! ### 5. Scope Escalation Recursive Set-Inclusion Monotonicity (`security/escalation.go`) -/
structure RecPath where mk :: (path : String) (isRec : Bool) deriving DecidableEq, Repr
def preFixRecExpanded (lex can : List RecPath) : Bool :=
  (can.any fun cp => cp.isRec && lex.any fun lp => lp.path == cp.path && !lp.isRec) ||
  (can.filter fun cp => cp.isRec && !lex.any fun lp => lp.path == cp.path).length >
    (lex.filter fun lp => lp.isRec && !can.any fun cp => cp.path == lp.path).length
/-- Models `diffScopedPaths` / `classifyCanonicalScopedPath` (`findScopedPath` lookup + 2-branch check). -/
def postFixRecExpanded (lex can : List RecPath) : Bool :=
  can.any fun cp => match lex.find? (·.path == cp.path) with | none => cp.isRec | some lp => cp.isRec && !lp.isRec
theorem escalation_rec_cardinality_bypass :
    preFixRecExpanded [⟨"/tmp/a", true⟩] [⟨"/var/b", true⟩] = false ∧ postFixRecExpanded [⟨"/tmp/a", true⟩] [⟨"/var/b", true⟩] = true := by decide
private theorem unique_path_eq {lex : List RecPath} (h : lex.Pairwise (·.path ≠ ·.path)) {x y : RecPath} (hx : x ∈ lex) (hy : y ∈ lex) (hp : x.path = y.path) : x = y := by
  induction h with | nil => nomatch hx | cons hne _ ih => rcases List.mem_cons.mp hx with rfl | hx' <;> rcases List.mem_cons.mp hy with rfl | hy' <;> first | rfl | exact absurd hp (hne _ hy') | exact absurd hp.symm (hne _ hx') | exact ih hx' hy'
/-- Sound unconditionally (no bypass); exact under `ScopeSnapshot`'s unique-path invariant (`scope.go`). -/
theorem escalation_set_monotonicity (lex can : List RecPath) :
    (postFixRecExpanded lex can = false → ∀ cp ∈ can, cp.isRec = true → ∃ lp ∈ lex, lp.path = cp.path ∧ lp.isRec = true) ∧
    (lex.Pairwise (·.path ≠ ·.path) → (∀ cp ∈ can, cp.isRec = true → ∃ lp ∈ lex, lp.path = cp.path ∧ lp.isRec = true) → postFixRecExpanded lex can = false) := by
  refine ⟨fun h cp hm hr => ?_, fun hu h => List.any_eq_false.mpr fun cp hm => ?_⟩
  · have hc := (List.any_eq_false.mp h) cp hm; cases hf : lex.find? (·.path == cp.path) with
    | none => simp [hf, hr] at hc | some lp => simp [hf, hr] at hc; exact ⟨lp, List.mem_of_find?_eq_some hf, by simpa using List.find?_some hf, hc⟩
  · cases hr : cp.isRec
    · cases lex.find? (·.path == cp.path) <;> simp
    · obtain ⟨lp, hlp, hpe, hlr⟩ := h cp hm hr; cases hf : lex.find? (·.path == cp.path) with
      | none => exact absurd (beq_iff_eq.mpr hpe) (by simpa using List.find?_eq_none.mp hf lp hlp)
      | some lp' => rw [unique_path_eq hu (List.mem_of_find?_eq_some hf) hlp ((by simpa using List.find?_some hf : lp'.path = cp.path).trans hpe.symm)]; simp [hlr]

end XOps.ExecSecurity

#print axioms XOps.ExecSecurity.cmd_quote_parity_injection
#print axioms XOps.ExecSecurity.cmd_wrap_preserves_single_command
#print axioms XOps.ExecSecurity.posix_cd_dash_oldpwd
#print axioms XOps.ExecSecurity.posix_cd_literal
#print axioms XOps.ExecSecurity.redact_non_idempotent
#print axioms XOps.ExecSecurity.redact_hash_tail_leak
#print axioms XOps.ExecSecurity.redact_posix_quote_tail_leak
#print axioms XOps.ExecSecurity.postFixScanSQ_posix_complete
#print axioms XOps.ExecSecurity.postFixScanSQ_ps_complete
#print axioms XOps.ExecSecurity.redact_wrapper_flag_leak
#print axioms XOps.ExecSecurity.redact_idempotent
#print axioms XOps.ExecSecurity.redact_no_secret_leak
#print axioms XOps.ExecSecurity.strip_csi_del_leak_bug
#print axioms XOps.ExecSecurity.strip_unicode_space_fixed
#print axioms XOps.ExecSecurity.strip_valid_and_bounded
#print axioms XOps.ExecSecurity.escalation_rec_cardinality_bypass
#print axioms XOps.ExecSecurity.escalation_set_monotonicity
