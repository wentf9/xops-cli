/-!
  specs/lean/TransferWAL.lean — Standalone Lean 4 formal falsification & soundness spec for XOps v2:
  WAL commit-marker rescue, dual-gen recovery (`Gen : Nat`), headroom bounds, and `VaultSaga` FSM.
  Verify with: `lean specs/lean/TransferWAL.lean`
-/
namespace XOps.TransferWAL

/-! ### 1. Byte-Level WAL Commit-Marker Rescue (`wal_frame.go`) -/

def isLowerHex (c : Char) : Bool :=
  ('0'.toNat ≤ c.toNat && c.toNat ≤ '9'.toNat) || ('a'.toNat ≤ c.toNat && c.toNat ≤ 'f'.toNat)
def hasValidHeader : List Char → Bool
  | 'v'::'1'::':'::h0::h1::h2::h3::h4::h5::h6::h7::':'::'{'::_ =>
    isLowerHex h0 && isLowerHex h1 && isLowerHex h2 && isLowerHex h3 &&
    isLowerHex h4 && isLowerHex h5 && isLowerHex h6 && isLowerHex h7
  | _ => false

inductive JSONScanStep where | done | cont (depth : Nat) (inStr esc : Bool)
def jsonScanStep (depth : Nat) (inStr esc : Bool) (c : Char) : JSONScanStep :=
  if inStr then
    if esc then .cont depth true false else if c == '\\' then .cont depth true true
    else if c == '"' then .cont depth false false else .cont depth true false
  else if c == '"' then .cont depth true false else if c == '{' then .cont (depth + 1) false false
  else if c == '}' then if depth == 1 then .done else .cont (depth - 1) false false
  else .cont depth false false
def scanJSONObjBody (depth : Nat) (inStr esc : Bool) : List Char → Option Nat
  | [] => none
  | c :: cs => match jsonScanStep depth inStr esc c with
    | .done => some 1 | .cont d s e => (scanJSONObjBody d s e cs).map (· + 1)
def scanJSONObjectEnd : List Char → Option Nat
  | '{' :: cs => (scanJSONObjBody 1 false false cs).map (· + 1) | _ => none
def findPrefixIdxAux (i : Nat) : List Char → Option Nat
  | 'v' :: '1' :: ':' :: _ => some i | _ :: cs => findPrefixIdxAux (i + 1) cs | [] => none

def preFixRescueAux (dec : List Char → Bool) : Nat → List Char → List (List Char)
  | 0, _ => []
  | fuel + 1, xs => match findPrefixIdxAux 0 xs with
    | none => []
    | some idx =>
      let cand := xs.drop idx
      match findPrefixIdxAux 0 (cand.drop 3) with
      | some next =>
        if dec (cand.take (3 + next)) then cand.take (3 + next) :: preFixRescueAux dec fuel (cand.drop (3 + next))
        else if dec cand then [cand] else preFixRescueAux dec fuel (cand.drop 3)
      | none => if dec cand then [cand] else preFixRescueAux dec fuel (cand.drop 3)
def preFixRescue (dec : List Char → Bool) (line : List Char) : List (List Char) :=
  preFixRescueAux dec (line.length + 1) (line.drop 1)

def postFixRescueAux (dec : List Char → Bool) : Nat → List Char → List (List Char)
  | 0, _ | _, [] => []
  | fuel + 1, xs =>
    if hasValidHeader xs then match scanJSONObjectEnd (xs.drop 12) with
      | some objLen =>
        let cand := xs.take (12 + objLen)
        if dec cand then cand :: postFixRescueAux dec fuel (xs.drop (12 + objLen))
        else postFixRescueAux dec fuel xs.tail
      | none => postFixRescueAux dec fuel xs.tail
    else postFixRescueAux dec fuel xs.tail
def postFixRescue (dec : List Char → Bool) (line : List Char) : List (List Char) :=
  postFixRescueAux dec (line.length + 1) line

def sampleCommitFrame : List Char := "v1:01234567:{\"id\":\"a\"}".toList
def sampleV1OpIDFrame : List Char := "v1:89abcdef:{\"id\":\"v1:x\"}".toList
def sampleOtherFrame : List Char := "v1:deadbeef:{\"k\":1}".toList

theorem counterexample_wal_mode_a :
    preFixRescue (· == sampleCommitFrame) (sampleCommitFrame ++ "X".toList) = [] ∧
    postFixRescue (· == sampleCommitFrame) (sampleCommitFrame ++ "X".toList) = [sampleCommitFrame] := ⟨by decide, by decide⟩
theorem counterexample_wal_mode_b :
    preFixRescue (· == sampleCommitFrame) ("T".toList ++ sampleCommitFrame ++ "J".toList) = [] ∧
    postFixRescue (· == sampleCommitFrame) ("T".toList ++ sampleCommitFrame ++ "J".toList) = [sampleCommitFrame] := ⟨by decide, by decide⟩
theorem counterexample_wal_mode_c :
    preFixRescue (· == sampleV1OpIDFrame) ("T".toList ++ sampleV1OpIDFrame ++ sampleOtherFrame) = [] ∧
    postFixRescue (· == sampleV1OpIDFrame) ("T".toList ++ sampleV1OpIDFrame ++ sampleOtherFrame) = [sampleV1OpIDFrame] := ⟨by decide, by decide⟩

private theorem scanJSONObjBody_append (d : Nat) (s e : Bool) (obj sfx : List Char) (n : Nat)
    (h : scanJSONObjBody d s e obj = some n) : scanJSONObjBody d s e (obj ++ sfx) = some n := by
  induction obj generalizing d s e n with
  | nil => cases h
  | cons c cs ih =>
    simp only [List.cons_append, scanJSONObjBody] at h ⊢
    cases hs : jsonScanStep d s e c with
    | done => simp only [hs] at h ⊢; exact h
    | cont d' s' e' =>
      simp only [hs] at h ⊢; cases h' : scanJSONObjBody d' s' e' cs with
      | none => simp [h'] at h
      | some k => simp only [h', Option.map_some] at h; rw [ih d' s' e' k h']; exact h

theorem scanJSONObjectEnd_append (obj sfx : List Char) (n : Nat)
    (h : scanJSONObjectEnd obj = some n) : scanJSONObjectEnd (obj ++ sfx) = some n := by
  cases obj with
  | nil => cases h
  | cons c cs =>
    by_cases hc : c = '{'
    · subst hc; simp only [scanJSONObjectEnd, List.cons_append] at h ⊢
      cases h' : scanJSONObjBody 1 false false cs with
      | none => simp [h'] at h
      | some k => simp only [h', Option.map_some] at h; rw [scanJSONObjBody_append 1 false false cs sfx k h']; exact h
    · simp [scanJSONObjectEnd, hc] at h

private theorem hasValidHeader_append (a b : List Char) (h : hasValidHeader a = true) :
    hasValidHeader (a ++ b) = true := by unfold hasValidHeader at h ⊢; split at h; exact h; cases h

private theorem postFixRescueAux_complete (dec : List Char → Bool) (hdr obj : List Char)
    (hhdrLen : hdr.length = 12) (hvalidHdr : hasValidHeader (hdr ++ obj) = true)
    (hobjEnd : scanJSONObjectEnd obj = some obj.length) (hdec : dec (hdr ++ obj) = true) :
    ∀ (pfx sfx : List Char) (fuel : Nat), fuel > (pfx ++ hdr ++ obj ++ sfx).length →
      ∃ m ∈ postFixRescueAux dec fuel (pfx ++ hdr ++ obj ++ sfx), dec m = true := by
  intro pfx; induction pfx with
  | nil =>
    intro sfx fuel hfuel; cases fuel with | zero => omega | succ f =>
    rw [show [] ++ hdr ++ obj ++ sfx = (hdr ++ obj) ++ sfx by simp [List.append_assoc]]
    have hne : (hdr ++ obj) ++ sfx ≠ [] := by intro h; have := congrArg List.length h; simp [hhdrLen] at this
    have hh := hasValidHeader_append _ sfx hvalidHdr
    have hdrop : ((hdr ++ obj) ++ sfx).drop 12 = obj ++ sfx := by
      rw [List.append_assoc, List.drop_append_of_le_length (by omega), ← hhdrLen, List.drop_length, List.nil_append]
    have hscan : scanJSONObjectEnd (((hdr ++ obj) ++ sfx).drop 12) = some obj.length := by rw [hdrop]; exact scanJSONObjectEnd_append obj sfx _ hobjEnd
    have htake : ((hdr ++ obj) ++ sfx).take (12 + obj.length) = hdr ++ obj := by
      rw [← show (hdr ++ obj).length = 12 + obj.length by simp [hhdrLen], List.take_left]
    cases hcons : (hdr ++ obj) ++ sfx with
    | nil => exact absurd hcons hne
    | cons _ _ => rw [hcons] at hh hscan htake; simp only [postFixRescueAux, hh, ↓reduceIte, hscan, htake, hdec]; exact ⟨_, List.Mem.head _, hdec⟩
  | cons p ps ih =>
    intro sfx fuel hfuel; cases fuel with | zero => omega | succ f =>
    have hfuel' : f > (ps ++ hdr ++ obj ++ sfx).length := by simp at hfuel ⊢; omega
    simp only [List.cons_append, postFixRescueAux]; repeat split
    all_goals first | (rename_i hhit; exact ⟨_, List.Mem.head _, hhit⟩) | exact ih sfx f hfuel'

/-- Unbounded completeness: for ANY prefix/suffix corruption around an intact commit-marker frame,
    `postFixRescue` always rescues at least one valid commit marker (preserving commit uncertainty). -/
theorem rescue_commit_marker_complete (dec : List Char → Bool) (hdr obj pfx sfx : List Char)
    (hhdrLen : hdr.length = 12) (hvalidHdr : hasValidHeader (hdr ++ obj) = true)
    (hobjEnd : scanJSONObjectEnd obj = some obj.length) (hdec : dec (hdr ++ obj) = true) :
    ∃ m ∈ postFixRescue dec (pfx ++ hdr ++ obj ++ sfx), dec m = true :=
  postFixRescueAux_complete dec hdr obj hhdrLen hvalidHdr hobjEnd hdec pfx sfx _ (by omega)

/-! ### 2. Dual-Generation Recovery (`core/domain/fsm/transfer.go`, arbitrary `Gen : Nat`) -/

inductive GenStatus where
  | validStreaming | validVerifying | validCommitted | validAborted | validUncertain
  | corruptUncertain | corruptPreCommitAborted | corruptOther | corruptNoHead
  deriving DecidableEq
structure JournalSnap where
  gen : Nat
  status : GenStatus
  deriving DecidableEq
inductive DualRecoveryOut where
  | recovered (gen : Nat) (status : GenStatus) | uncertain (gen : Nat) | rejectCorrupt
  deriving DecidableEq

def hasHead (s : JournalSnap) : Bool := s.status != .corruptNoHead
def isValidSnap (s : JournalSnap) : Bool := match s.status with
  | .validStreaming | .validVerifying | .validCommitted | .validAborted | .validUncertain => true | _ => false
def isUncertainSnap (s : JournalSnap) : Bool := s.status == .validUncertain || s.status == .corruptUncertain

def preFixDualRecover (active staging : JournalSnap) : DualRecoveryOut :=
  if hasHead active && hasHead staging && active.gen == staging.gen then .rejectCorrupt
  else if active.status == .validUncertain then .uncertain active.gen
  else if staging.status == .validUncertain then .uncertain staging.gen
  else if isValidSnap active && isValidSnap staging then
    let (lo, hi) := if active.gen > staging.gen then (staging, active) else (active, staging)
    if lo.status == .validCommitted then .rejectCorrupt else .recovered hi.gen hi.status
  else if isValidSnap active then .recovered active.gen active.status
  else if isValidSnap staging then
    if !hasHead active || staging.gen ≤ active.gen then .rejectCorrupt else .recovered staging.gen staging.status
  else .rejectCorrupt

def postFixDualRecover (a b : JournalSnap) : DualRecoveryOut :=
  if hasHead a && hasHead b && a.gen == b.gen then .rejectCorrupt
  else if isUncertainSnap a && isUncertainSnap b then .uncertain (max a.gen b.gen)
  else if isUncertainSnap a then .uncertain a.gen
  else if isUncertainSnap b then .uncertain b.gen
  else if isValidSnap a && isValidSnap b then
    let (lo, hi) := if a.gen > b.gen then (b, a) else (a, b)
    if lo.status == .validCommitted then .rejectCorrupt else .recovered hi.gen hi.status
  else if isValidSnap a then
    if !hasHead b || a.gen ≤ b.gen || b.status != .corruptPreCommitAborted then .rejectCorrupt else .recovered a.gen a.status
  else if isValidSnap b then
    if !hasHead a || b.gen ≤ a.gen || a.status != .corruptPreCommitAborted then .rejectCorrupt else .recovered b.gen b.status
  else .rejectCorrupt

theorem counterexample_dual_rollback_and_asymmetry :
    let g1 : JournalSnap := ⟨1, .validStreaming⟩; let badG2 : JournalSnap := ⟨2, .corruptOther⟩
    preFixDualRecover g1 badG2 = .recovered 1 .validStreaming ∧ preFixDualRecover badG2 g1 = .rejectCorrupt ∧
    postFixDualRecover g1 badG2 = .rejectCorrupt ∧ postFixDualRecover badG2 g1 = .rejectCorrupt := ⟨by decide, by decide, by decide, by decide⟩
theorem counterexample_dual_unsafe_corrupt_lower :
    let badG1 : JournalSnap := ⟨1, .corruptUncertain⟩; let g2 : JournalSnap := ⟨2, .validStreaming⟩
    preFixDualRecover badG1 g2 = .recovered 2 .validStreaming ∧ postFixDualRecover badG1 g2 = .uncertain 1 := ⟨by decide, by decide⟩

theorem postFixDualRecover_symmetric (a b : JournalSnap) : postFixDualRecover a b = postFixDualRecover b a := by
  cases a with | mk ga sa => cases b with | mk gb sb =>
  unfold postFixDualRecover hasHead isValidSnap isUncertainSnap; dsimp only
  by_cases hlt : ga < gb
  · cases sa <;> cases sb <;> simp [beq_false_of_ne (show ga ≠ gb by omega), beq_false_of_ne (show gb ≠ ga by omega),
      show ¬ ga > gb by omega, show gb > ga by omega, show ga ≤ gb by omega, show ¬ gb ≤ ga by omega, Nat.max_eq_right (Nat.le_of_lt hlt), Nat.max_eq_left (Nat.le_of_lt hlt)]
  · by_cases heq : ga = gb
    · subst heq; cases sa <;> cases sb <;> simp
    · cases sa <;> cases sb <;> simp [beq_false_of_ne (show ga ≠ gb by omega), beq_false_of_ne (show gb ≠ ga by omega),
        show ga > gb by omega, show ¬ gb > ga by omega, show ¬ ga ≤ gb by omega, show gb ≤ ga by omega, Nat.max_eq_left (show gb ≤ ga by omega), Nat.max_eq_right (show gb ≤ ga by omega)]
theorem postFixDualRecover_no_generation_rollback (a b : JournalSnap) (g : Nat) (st : GenStatus)
    (h : postFixDualRecover a b = .recovered g st) :
    (hasHead a = true → a.gen ≤ g) ∧ (hasHead b = true → b.gen ≤ g) ∧ hasHead a = true ∧ hasHead b = true ∧
    (a.gen ≥ b.gen → isValidSnap a = true) ∧ (b.gen ≥ a.gen → isValidSnap b = true) := by
  cases a with | mk ga sa => cases b with | mk gb sb =>
  unfold postFixDualRecover hasHead isValidSnap isUncertainSnap at h; unfold hasHead isValidSnap; dsimp only at h ⊢
  by_cases hlt : ga < gb
  · cases sa <;> cases sb <;> simp [beq_false_of_ne (show ga ≠ gb by omega), show ¬ ga > gb by omega, show ga ≤ gb by omega, show ¬ gb ≤ ga by omega] at h ⊢; all_goals rcases h with ⟨rfl, rfl⟩; omega
  · by_cases heq : ga = gb
    · subst heq; cases sa <;> cases sb <;> simp at h
    · cases sa <;> cases sb <;> simp [beq_false_of_ne (show ga ≠ gb by omega), show ga > gb by omega, show ¬ ga ≤ gb by omega, show gb ≤ ga by omega] at h ⊢; all_goals rcases h with ⟨rfl, rfl⟩; omega
theorem postFixDualRecover_uncertain_dominates (a b : JournalSnap)
    (hunc : isUncertainSnap a = true ∨ isUncertainSnap b = true) (hne : hasHead a = true ∧ hasHead b = true → a.gen ≠ b.gen) :
    ∃ g, postFixDualRecover a b = .uncertain g := by
  cases a with | mk ga sa => cases b with | mk gb sb =>
  unfold postFixDualRecover hasHead isUncertainSnap at *; dsimp only at *
  cases sa <;> cases sb <;> simp at hunc hne ⊢; all_goals try simp [hne]; all_goals exact ⟨_, rfl⟩
theorem postFixDualRecover_no_split_brain (a b : JournalSnap) (g : Nat) (st : GenStatus)
    (hlt : a.gen < b.gen) (hcom : a.status = .validCommitted) : postFixDualRecover a b ≠ .recovered g st := by
  cases a with | mk ga sa => cases b with | mk gb sb =>
  subst hcom; unfold postFixDualRecover hasHead isValidSnap isUncertainSnap; dsimp only at hlt ⊢
  cases sb <;> simp [beq_false_of_ne (show ga ≠ gb by omega), show ¬ ga > gb by omega, show ga ≤ gb by omega]

/-! ### 3. `MaxJournalRecords` & WAL Byte-Headroom Exact Off-by-One Soundness -/

def canChunkNonFinal (nextSeq maxR : Nat) : Prop := nextSeq + 4 ≤ maxR
def canChunkFinal (nextSeq maxR : Nat) : Prop := nextSeq + 3 ≤ maxR
def canVerifyCommit (nextSeq maxR : Nat) : Prop := nextSeq + 2 ≤ maxR
def canTerminal (nextSeq maxR : Nat) : Prop := nextSeq ≤ maxR
theorem fsm_headroom_exact_sound (nextSeq maxR : Nat) :
    (canChunkNonFinal nextSeq maxR → canChunkFinal (nextSeq + 1) maxR ∧ canTerminal (nextSeq + 1) maxR) ∧
    (canChunkFinal nextSeq maxR → canVerifyCommit (nextSeq + 1) maxR ∧ canTerminal (nextSeq + 1) maxR) ∧
    (canVerifyCommit nextSeq maxR → nextSeq ≤ maxR ∧ nextSeq + 1 ≤ maxR ∧ canTerminal (nextSeq + 2) maxR) := by
  unfold canChunkNonFinal canChunkFinal canVerifyCommit canTerminal; omega
theorem wal_byte_headroom_exact_sound (curSize frameLen termLen maxBytes : Nat) :
    (curSize + 2 * frameLen ≤ maxBytes → termLen ≤ frameLen → curSize + frameLen ≤ maxBytes ∧ curSize + frameLen + termLen ≤ maxBytes) ∧
    (curSize + 4 * frameLen ≤ maxBytes → termLen ≤ frameLen → curSize + frameLen ≤ maxBytes ∧ curSize + frameLen + termLen ≤ maxBytes) := by omega

/-! ### 4. Exhaustive `VaultSaga` FSM Safety & Termination (`vault_saga*.go`) -/

structure VaultCtx where
  sagaValid : Bool
  newRef : Nat
  oldRef : Option Nat
  deriving DecidableEq
def preFixCtxValid (c : VaultCtx) : Bool := c.sagaValid
def postFixCtxValid (c : VaultCtx) : Bool :=
  c.sagaValid && match c.oldRef with | none => true | some old => old != c.newRef
theorem counterexample_vault_ctx_same_ref :
    let bad : VaultCtx := ⟨true, 7, some 7⟩
    preFixCtxValid bad = true ∧ postFixCtxValid bad = false := ⟨by decide, by decide⟩

inductive VaultState where
  | init | writingNew | verifyingReadback | committingConfig | checkingOldRefs | deletingOld | compensating
  | completed | rolledBack | uncertainDurability | failedUncertain
  deriving DecidableEq
inductive SideOutcome where | succeeded | failedNotApplied | unknown deriving DecidableEq
inductive Durability where | committed | notApplied | appliedNotDurable | unknown deriving DecidableEq
inductive VaultInput where
  | start | writeNew (o : SideOutcome) | readback (o : SideOutcome) (matched : Bool)
  | commitCAS (d : Durability) | oldRefs (ok : Bool) (count : Nat) | deleteOld (o : SideOutcome) | compensate (o : SideOutcome)
  deriving DecidableEq
inductive VaultEffect where
  | writeNew (ref : Nat) | verifyReadback (ref : Nat) | commitConfigCAS (ref : Nat)
  | checkOldRefs (ref : Nat) | deleteOld (ref : Nat) | compensateDeleteNew (ref : Nat)
  deriving DecidableEq

def isTerminal : VaultState → Bool
  | .completed | .rolledBack | .uncertainDurability | .failedUncertain => true | _ => false
def vaultRank : VaultState → Nat
  | .init => 0 | .writingNew => 1 | .verifyingReadback => 2 | .committingConfig => 3
  | .checkingOldRefs | .compensating => 4 | .deletingOld => 5 | _ => 6

def stepVaultSaga (c : VaultCtx) (s : VaultState) (i : VaultInput) : Option (VaultState × Option VaultEffect) :=
  if !postFixCtxValid c then none
  else match s, i with
  | .init, .start => some (.writingNew, some (.writeNew c.newRef))
  | .writingNew, .writeNew .succeeded => some (.verifyingReadback, some (.verifyReadback c.newRef))
  | .writingNew, .writeNew .failedNotApplied => some (.rolledBack, none)
  | .writingNew, .writeNew .unknown => some (.failedUncertain, none)
  | .verifyingReadback, .readback .succeeded true => some (.committingConfig, some (.commitConfigCAS c.newRef))
  | .verifyingReadback, .readback .succeeded false | .verifyingReadback, .readback .failedNotApplied _ =>
    some (.compensating, some (.compensateDeleteNew c.newRef))
  | .verifyingReadback, .readback .unknown _ => some (.failedUncertain, none)
  | .committingConfig, .commitCAS .committed =>
    match c.oldRef with | some old => some (.checkingOldRefs, some (.checkOldRefs old)) | none => some (.completed, none)
  | .committingConfig, .commitCAS .notApplied => some (.compensating, some (.compensateDeleteNew c.newRef))
  | .committingConfig, .commitCAS .appliedNotDurable => some (.uncertainDurability, none)
  | .committingConfig, .commitCAS .unknown => some (.failedUncertain, none)
  | .checkingOldRefs, .oldRefs false _ => some (.failedUncertain, none)
  | .checkingOldRefs, .oldRefs true count => match c.oldRef with
    | some old => if count > 0 then some (.completed, none) else some (.deletingOld, some (.deleteOld old))
    | none => some (.completed, none)
  | .deletingOld, .deleteOld .succeeded => some (.completed, none)
  | .deletingOld, .deleteOld .failedNotApplied | .deletingOld, .deleteOld .unknown => some (.failedUncertain, none)
  | .compensating, .compensate .succeeded => some (.rolledBack, none)
  | .compensating, .compensate .failedNotApplied | .compensating, .compensate .unknown => some (.failedUncertain, none)
  | _, _ => none

private theorem vault_step_props (c : VaultCtx) (s s' : VaultState) (i : VaultInput) (eff : Option VaultEffect)
    (h : stepVaultSaga c s i = some (s', eff)) :
    (vaultRank s < vaultRank s' ∧ vaultRank s' ≤ 6 ∧ isTerminal s = false) ∧
    (s' = .checkingOldRefs → s = .committingConfig ∧ i = .commitCAS .committed) ∧
    (s' = .deletingOld → s = .checkingOldRefs ∧ i = .oldRefs true 0) ∧
    (∀ target, eff = some (.deleteOld target) → s = .checkingOldRefs ∧ i = .oldRefs true 0 ∧ target ≠ c.newRef) ∧
    (∀ target, eff = some (.compensateDeleteNew target) → vaultRank s ≤ 3) := by
  unfold stepVaultSaga at h
  cases hcv : postFixCtxValid c <;> simp only [hcv, Bool.not_true, Bool.not_false, ↓reduceIte] at h
  · cases h
  · cases s <;> cases i; all_goals try cases h
    · exact ⟨⟨by decide, by decide, rfl⟩, by decide, by decide, (fun _ h => nomatch h), (fun _ h => nomatch h)⟩
    · rename_i o; cases o <;> cases h <;> exact ⟨⟨by decide, by decide, rfl⟩, by decide, by decide, (fun _ h => nomatch h), (fun _ h => nomatch h)⟩
    · rename_i o m; cases o <;> cases m <;> cases h <;> exact ⟨⟨by decide, by decide, rfl⟩, by decide, by decide, (fun _ h => nomatch h), (fun _ _ => by decide)⟩
    · rename_i d; cases d
      · cases ho : c.oldRef <;> simp only [ho] at h <;> cases h <;>
          exact ⟨⟨by decide, by decide, rfl⟩, (fun _ => ⟨rfl, rfl⟩), by decide, (fun _ h => nomatch h), (fun _ h => nomatch h)⟩
      · cases h; exact ⟨⟨by decide, by decide, rfl⟩, by decide, by decide, (fun _ h => nomatch h), (fun _ _ => by decide)⟩
      · cases h; exact ⟨⟨by decide, by decide, rfl⟩, by decide, by decide, (fun _ h => nomatch h), (fun _ h => nomatch h)⟩
      · cases h; exact ⟨⟨by decide, by decide, rfl⟩, by decide, by decide, (fun _ h => nomatch h), (fun _ h => nomatch h)⟩
    · rename_i ok cnt; cases ok
      · cases h; exact ⟨⟨by decide, by decide, rfl⟩, (fun h => nomatch h), (fun h => nomatch h), (fun _ h => nomatch h), (fun _ h => nomatch h)⟩
      · cases ho : c.oldRef with
        | none => simp only [ho] at h; cases h; exact ⟨⟨by decide, by decide, rfl⟩, (fun h => nomatch h), (fun h => nomatch h), (fun _ h => nomatch h), (fun _ h => nomatch h)⟩
        | some old =>
          by_cases hgt : cnt > 0 <;> simp only [ho, hgt, ↓reduceIte] at h <;> cases h
          · exact ⟨⟨by decide, by decide, rfl⟩, (fun h => nomatch h), (fun h => nomatch h), (fun _ h => nomatch h), (fun _ h => nomatch h)⟩
          · have hcnt : cnt = 0 := by omega
            subst hcnt
            have hne : old ≠ c.newRef := by unfold postFixCtxValid at hcv; simp only [ho, Bool.and_eq_true, bne_iff_ne] at hcv; exact hcv.2
            exact ⟨⟨by decide, by decide, rfl⟩, (fun h => nomatch h), (fun _ => ⟨rfl, rfl⟩), (fun _ he => by cases he; exact ⟨rfl, rfl, hne⟩), (fun _ h => nomatch h)⟩
    · rename_i o; cases o <;> cases h <;> exact ⟨⟨by decide, by decide, rfl⟩, by decide, by decide, (fun _ h => nomatch h), (fun _ h => nomatch h)⟩
    · rename_i o; cases o <;> cases h <;> exact ⟨⟨by decide, by decide, rfl⟩, by decide, by decide, (fun _ h => nomatch h), (fun _ h => nomatch h)⟩

inductive VaultTrace (c : VaultCtx) : VaultState → Nat → Bool → Bool → Bool → Prop where
  | init : VaultTrace c .init 0 false false false
  | step {s s' : VaultState} {n : Nat} {casCom casNoComp oldZero : Bool} (i : VaultInput) (eff : Option VaultEffect) :
      VaultTrace c s n casCom casNoComp oldZero → stepVaultSaga c s i = some (s', eff) →
      VaultTrace c s' (n + 1) (casCom || (s == .committingConfig && i == .commitCAS .committed))
        (casNoComp || (s == .committingConfig && (i == .commitCAS .committed || i == .commitCAS .appliedNotDurable || i == .commitCAS .unknown)))
        (oldZero || (s == .checkingOldRefs && i == .oldRefs true 0))

private theorem vault_trace_inv (c : VaultCtx) (s : VaultState) (n : Nat) (casCom casNoComp oldZero : Bool)
    (ht : VaultTrace c s n casCom casNoComp oldZero) :
    n ≤ vaultRank s ∧ (s = .checkingOldRefs → casCom = true) ∧
    (s = .deletingOld → casCom = true ∧ oldZero = true) ∧ (casNoComp = true → vaultRank s ≥ 4) := by
  induction ht with
  | init => exact ⟨by decide, by decide, by decide, by decide⟩
  | @step s0 s1 n0 casCom0 casNoComp0 oldZero0 i eff _ hstep ih =>
    have hp := vault_step_props c s0 s1 i eff hstep
    refine ⟨by omega, ?_, ?_, ?_⟩
    · intro hs1; rcases hp.2.1 hs1 with ⟨rfl, rfl⟩; simp
    · intro hs1; rcases hp.2.2.1 hs1 with ⟨rfl, rfl⟩; exact ⟨by simp [ih.2.1 rfl], by simp⟩
    · intro hnc; simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq] at hnc
      rcases hnc with h0 | ⟨rfl, _⟩
      · have := ih.2.2.2 h0; omega
      · have : vaultRank .committingConfig = 3 := rfl; omega

theorem vault_saga_delete_old_never_targets_new_ref (c : VaultCtx) (s s' : VaultState)
    (i : VaultInput) (target : Nat) (h : stepVaultSaga c s i = some (s', some (.deleteOld target))) :
    target ≠ c.newRef := ((vault_step_props c s s' i _ h).2.2.2.1 target rfl).2.2
theorem vault_saga_terminates_le_6 (c : VaultCtx) (s : VaultState) (n : Nat)
    (casCom casNoComp oldZero : Bool) (ht : VaultTrace c s n casCom casNoComp oldZero) : n ≤ 6 := by
  have hle := (vault_trace_inv c s n casCom casNoComp oldZero ht).1; cases s <;> simp [vaultRank] at hle <;> omega
theorem vault_saga_delete_old_preceded_by_commit_and_zero_refs (c : VaultCtx) (s s' : VaultState)
    (n : Nat) (casCom casNoComp oldZero : Bool) (i : VaultInput) (target : Nat)
    (ht : VaultTrace c s n casCom casNoComp oldZero) (hstep : stepVaultSaga c s i = some (s', some (.deleteOld target))) :
    casCom = true ∧ i = .oldRefs true 0 := by
  have hinv := vault_trace_inv c s n casCom casNoComp oldZero ht
  rcases (vault_step_props c s s' i _ hstep).2.2.2.1 target rfl with ⟨rfl, rfl, _⟩; exact ⟨hinv.2.1 rfl, rfl⟩
theorem vault_saga_no_compensate_after_commit_or_uncertain (c : VaultCtx) (s s' : VaultState)
    (n : Nat) (casCom oldZero : Bool) (i : VaultInput) (target : Nat)
    (ht : VaultTrace c s n casCom true oldZero) (hstep : stepVaultSaga c s i = some (s', some (.compensateDeleteNew target))) : False := by
  have hge := (vault_trace_inv c s n casCom true oldZero ht).2.2.2 rfl
  have hle := (vault_step_props c s s' i _ hstep).2.2.2.2 target rfl; omega

end XOps.TransferWAL

/-! ### 5. Axiom Cleanliness Audit -/
#print axioms XOps.TransferWAL.counterexample_wal_mode_a
#print axioms XOps.TransferWAL.counterexample_wal_mode_b
#print axioms XOps.TransferWAL.counterexample_wal_mode_c
#print axioms XOps.TransferWAL.rescue_commit_marker_complete
#print axioms XOps.TransferWAL.counterexample_dual_rollback_and_asymmetry
#print axioms XOps.TransferWAL.counterexample_dual_unsafe_corrupt_lower
#print axioms XOps.TransferWAL.postFixDualRecover_symmetric
#print axioms XOps.TransferWAL.postFixDualRecover_no_generation_rollback
#print axioms XOps.TransferWAL.postFixDualRecover_uncertain_dominates
#print axioms XOps.TransferWAL.postFixDualRecover_no_split_brain
#print axioms XOps.TransferWAL.fsm_headroom_exact_sound
#print axioms XOps.TransferWAL.wal_byte_headroom_exact_sound
#print axioms XOps.TransferWAL.counterexample_vault_ctx_same_ref
#print axioms XOps.TransferWAL.vault_saga_delete_old_never_targets_new_ref
#print axioms XOps.TransferWAL.vault_saga_terminates_le_6
#print axioms XOps.TransferWAL.vault_saga_delete_old_preceded_by_commit_and_zero_refs
#print axioms XOps.TransferWAL.vault_saga_no_compensate_after_commit_or_uncertain
