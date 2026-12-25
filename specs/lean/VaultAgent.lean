/-!
  specs/lean/VaultAgent.lean
  Standalone Lean 4 formal falsification & soundness spec for XOps v2
  `internal/host/vault/agent` multi-vault `entries`/`minEpochs` barrier state
  machine (`UInt64` epochs + monotonic time) and `internal/host/vault/offline`
  `itemAAD` / `itemsDirNameForGen*` algebraic injectivity.
  Verify with: `lean specs/lean/VaultAgent.lean`
-/

namespace XOps.VaultAgent

abbrev VaultID := Nat
abbrev Time := Nat
inductive Status where | ok | stale | err deriving DecidableEq, Repr
structure CacheEntry where
  epoch : UInt64
  idleTTL : Nat
  lastActive : Time
  deriving DecidableEq, Repr
def isEntryExpired (e : CacheEntry) (now : Time) : Bool := e.idleTTL > 0 && decide (now ≥ e.lastActive + e.idleTTL)
def maxU64 : UInt64 := UInt64.ofNat (UInt64.size - 1)
def u64Max (a b : UInt64) : UInt64 := if a > b then a else b
/-! ### 1. Faithful Pre-Fix Model (`agent/server.go`) & 4 Counterexample Witnesses -/
abbrev AMap (α : Type) := List (VaultID × α)
def amapGet {α : Type} (m : AMap α) (k : VaultID) : Option α := (m.find? (fun p => p.1 == k)).map Prod.snd
def amapHas {α : Type} (m : AMap α) (k : VaultID) : Bool := (amapGet m k).isSome
def amapSet {α : Type} (m : AMap α) (k : VaultID) (v : α) : AMap α :=
  match m with | [] => [(k, v)] | (k', v') :: r => if k' == k then (k, v) :: r else (k', v') :: amapSet r k v
def amapDel {α : Type} (m : AMap α) (k : VaultID) : AMap α := m.filter (fun p => p.1 != k)
structure PreBarrier where
  minEpoch : UInt64
  updatedAt : Time
  deriving DecidableEq, Repr
structure PreServer where
  ioTimeout : Nat
  maxTracked : Nat
  entries : AMap CacheEntry
  minEpochs : AMap PreBarrier
  deriving DecidableEq, Repr
def preCanEvictInactive (s : PreServer) (vid : VaultID) (now : Time) : Bool :=
  match amapGet s.minEpochs vid with
  | none => false | some rec => !amapHas s.entries vid && !decide (now < rec.updatedAt + s.ioTimeout)
def preRecordMinEpoch (s : PreServer) (vid : VaultID) (ep : UInt64) (now : Time) : AMap PreBarrier × Bool :=
  if ep == 0 then (s.minEpochs, true)
  else match amapGet s.minEpochs vid with
    | some prev => (amapSet s.minEpochs vid ⟨u64Max ep prev.minEpoch, now⟩, true)
    | none => if s.minEpochs.length ≥ s.maxTracked then
        match s.minEpochs.find? (fun p => preCanEvictInactive s p.1 now) with
        | none => (s.minEpochs, false) | some v => (amapSet (amapDel s.minEpochs v.1) vid ⟨ep, now⟩, true)
      else (amapSet s.minEpochs vid ⟨ep, now⟩, true)
def preHandleStore (s : PreServer) (vid : VaultID) (ep : UInt64) (ttl : Nat) (now : Time) : PreServer × Status :=
  if (match amapGet s.minEpochs vid with | some b => decide (ep < b.minEpoch) | none => false) then (s, .stale)
  else let (m', ok) := preRecordMinEpoch s vid ep now
       if !ok then (s, .err) else ({ s with minEpochs := m', entries := amapSet s.entries vid ⟨ep, ttl, now⟩ }, .ok)
def preHandleEvictAll (s : PreServer) (now : Time) : PreServer × Status :=
  let (s', failed) := s.entries.foldl (fun (acc : PreServer × Bool) p =>
    let st := { acc.1 with entries := amapDel acc.1.entries p.1 }
    if p.2.epoch < maxU64 then let (m', ok) := preRecordMinEpoch st p.1 (p.2.epoch + 1) now; ({ st with minEpochs := m' }, acc.2 || !ok)
    else (st, acc.2)) (s, false)
  (s', if failed then .err else .ok)
def preSweepExpired (s : PreServer) (now : Time) : PreServer := { s with entries := s.entries.filter (fun p => !isEntryExpired p.2 now) }

/-- Witness 1 (Item 1): `handleEvictAll` bumps `minEpochs[1] = 2 > diskEpoch(1) = 1` (permanent wedge). -/
theorem evictAll_wedges_unlock :
    let s0 : PreServer := ⟨5000, 256, [(1, ⟨1, 60000, 0⟩)], [(1, ⟨1, 0⟩)]⟩
    (preHandleEvictAll s0 100).2 = .ok ∧ ∀ t : Time, (preHandleStore (preHandleEvictAll s0 100).1 1 1 60000 t).2 = .stale := by
  have hs1 : preHandleEvictAll ⟨5000, 256, [(1, ⟨1, 60000, 0⟩)], [(1, ⟨1, 0⟩)]⟩ 100 = (⟨5000, 256, [], [(1, ⟨2, 100⟩)]⟩, .ok) := by decide
  refine ⟨by rw [hs1], fun t => ?_⟩; rw [hs1]; simp [preHandleStore, amapGet]
/-- Witness 2 (Item 2): `epoch == maxU64` skips barrier insert, letting delayed `opStore` resurrect. -/
theorem maxUint64_barrier_bypass :
    let r1 := preHandleEvictAll ⟨5000, 256, [(1, ⟨maxU64, 60000, 0⟩)], [(1, ⟨maxU64, 0⟩)]⟩ 100
    let r2 := preHandleStore r1.1 1 maxU64 60000 101
    r1.2 = .ok ∧ r2.2 = .ok ∧ amapHas r2.1.entries 1 = true := by decide
/-- Witness 3 (Item 3): `epoch == 0` skips slot reservation; `EvictAll` wipes before failing barrier insert. -/
theorem epoch0_partial_wipe_resurrection :
    let r1 := preHandleStore ⟨5000, 2, [], [(1, ⟨2, 100⟩), (2, ⟨2, 100⟩)]⟩ 3 0 60000 100
    let r2 := preHandleEvictAll r1.1 101
    let r3 := preHandleStore r2.1 3 0 60000 102
    r1.2 = .ok ∧ r2.2 = .err ∧ amapHas r2.1.entries 3 = false ∧ r3.2 = .ok ∧ amapHas r3.1.entries 3 = true := by decide
/-- Witness 4 (Item 4): `sweepExpired` leaves `updatedAt` stale -> 0ms inactive eviction. -/
theorem stale_updatedAt_0ms_eviction :
    let s1 := preSweepExpired ⟨5000, 256, [(1, ⟨5, 600000, 0⟩)], [(1, ⟨5, 0⟩)]⟩ 600000
    amapHas s1.entries 1 = false ∧ preCanEvictInactive s1 1 600000 = true := by decide

/-! ### 2. Post-Fix Go Model (`agent/server.go`, unique-key maps) -/

structure PostBarrier where
  minEpoch : UInt64
  blockUpToEpoch : UInt64
  hasTransientBlock : Bool
  blockUntil : Time
  updatedAt : Time
  deriving DecidableEq, Repr
def blocksEpoch (b : PostBarrier) (ep : UInt64) (now : Time) : Bool :=
  decide (ep < b.minEpoch) || (b.hasTransientBlock && decide (now < b.blockUntil) && decide (ep ≤ b.blockUpToEpoch))
def fset {α : Type} (m : VaultID → Option α) (k : VaultID) (v : α) : VaultID → Option α := fun x => if x = k then some v else m x
def fdel {α : Type} (m : VaultID → Option α) (k : VaultID) : VaultID → Option α := fun x => if x = k then none else m x
structure PostServer where
  ioTimeout : Nat
  entries : VaultID → Option CacheEntry
  minEpochs : VaultID → Option PostBarrier
def postCanEvictInactive (s : PostServer) (vid : VaultID) (now : Time) : Bool :=
  match s.minEpochs vid with
  | none => false
  | some rec => (s.entries vid).isNone && !(rec.hasTransientBlock && decide (now < rec.blockUntil)) &&
      (rec.minEpoch == 0 || !decide (now < rec.updatedAt + s.ioTimeout))
def postOnEntryDeactivated (m : VaultID → Option PostBarrier) (vid : VaultID) (now : Time) : VaultID → Option PostBarrier :=
  match m vid with
  | none => m
  | some b =>
    let b' := if b.hasTransientBlock && !decide (now < b.blockUntil) then { b with hasTransientBlock := false, blockUpToEpoch := 0, blockUntil := 0 } else b
    if b'.minEpoch == 0 && !b'.hasTransientBlock then fdel m vid else fset m vid { b' with updatedAt := now }
def postUpdateBarrier (prev : PostBarrier) (ep : UInt64) (now : Time) : PostBarrier :=
  let nextEp := u64Max ep prev.minEpoch
  if prev.hasTransientBlock && (!decide (now < prev.blockUntil) || decide (nextEp > prev.blockUpToEpoch)) then ⟨nextEp, 0, false, 0, now⟩
  else { prev with minEpoch := nextEp, updatedAt := now }
def postRecordTransient (prevOpt : Option PostBarrier) (ioTimeout : Nat) (ep : UInt64) (now : Time) : PostBarrier :=
  match prevOpt with
  | none => ⟨ep, ep, true, now + ioTimeout, now⟩
  | some prev =>
    if prev.hasTransientBlock && decide (now < prev.blockUntil) then
      ⟨u64Max ep prev.minEpoch, u64Max ep prev.blockUpToEpoch, true, max (now + ioTimeout) prev.blockUntil, now⟩
    else ⟨u64Max ep prev.minEpoch, ep, true, now + ioTimeout, now⟩
def postHandleStore (s : PostServer) (vid : VaultID) (ep : UInt64) (ttl : Nat) (now : Time)
    (hasSlot : Bool) (victim : Option VaultID) : PostServer × Status :=
  if (match s.minEpochs vid with | some b => blocksEpoch b ep now | none => false) then (s, .stale)
  else match s.minEpochs vid with
    | some prev => ({ s with minEpochs := fset s.minEpochs vid (postUpdateBarrier prev ep now), entries := fset s.entries vid ⟨ep, ttl, now⟩ }, .ok)
    | none => if !hasSlot then (s, .err)
      else let base := match victim with | some v => fdel s.minEpochs v | none => s.minEpochs
           ({ s with minEpochs := fset base vid ⟨ep, 0, false, 0, now⟩, entries := fset s.entries vid ⟨ep, ttl, now⟩ }, .ok)
def postHandleEvict (s : PostServer) (vid : VaultID) (minEp : UInt64) (now : Time) (hasSlot : Bool) (victim : Option VaultID) : PostServer × Status :=
  let s1 := { s with entries := fdel s.entries vid }
  if minEp == 0 then ({ s1 with minEpochs := postOnEntryDeactivated s1.minEpochs vid now }, .ok)
  else match s1.minEpochs vid with
    | some prev => ({ s1 with minEpochs := fset s1.minEpochs vid (postUpdateBarrier prev minEp now) }, .ok)
    | none => if !hasSlot then (s1, .err)
      else let base := match victim with | some v => fdel s1.minEpochs v | none => s1.minEpochs
           ({ s1 with minEpochs := fset base vid ⟨minEp, 0, false, 0, now⟩ }, .ok)
def postHandleEvictAll (s : PostServer) (now : Time) : PostServer × Status :=
  let m' := fun vid => match s.entries vid with | some e => some (postRecordTransient (s.minEpochs vid) s.ioTimeout e.epoch now) | none => s.minEpochs vid
  ({ s with entries := fun _ => none, minEpochs := m' }, .ok)

/-! ### 3. Post-Fix Unbounded Soundness Theorems (∀ UInt64, ∀ Time, 0 sorry) -/
structure WellFormed (s : PostServer) (diskEpoch : VaultID → UInt64) : Prop where
  ioPos    : s.ioTimeout > 0
  slotInv  : ∀ vid, (s.entries vid).isSome = true → (s.minEpochs vid).isSome = true
  epochInv : ∀ vid e b, s.entries vid = some e → s.minEpochs vid = some b → e.epoch ≤ b.minEpoch
  diskInv  : ∀ vid b, s.minEpochs vid = some b → b.minEpoch ≤ diskEpoch vid
private theorem u64_not_lt {a b : UInt64} (h : b ≤ a) : ¬ (a < b) := fun hlt => Nat.not_lt.mpr (UInt64.le_iff_toNat_le.mp h) (UInt64.lt_iff_toNat_lt.mp hlt)
private theorem u64_le_max_left (a b : UInt64) : a ≤ u64Max a b := by
  unfold u64Max; split; · exact UInt64.le_refl _
  · rename_i h; exact UInt64.le_iff_toNat_le.mpr (Nat.le_of_not_lt fun hlt => h (UInt64.lt_iff_toNat_lt.mpr hlt))
private theorem u64_max_of_le {a b : UInt64} (h : a ≤ b) : u64Max a b = b := by
  unfold u64Max; have hnot : ¬ (a > b) := fun hgt => Nat.not_lt.mpr (UInt64.le_iff_toNat_le.mp h) (UInt64.lt_iff_toNat_lt.mp hgt)
  simp [hnot]
private theorem postRecordTransient_spec (p : Option PostBarrier) (io : Nat) (ep : UInt64) (now : Time) :
    (postRecordTransient p io ep now).hasTransientBlock = true ∧ ep ≤ (postRecordTransient p io ep now).blockUpToEpoch ∧
    now + io ≤ (postRecordTransient p io ep now).blockUntil ∧ (postRecordTransient p io ep now).updatedAt = now := by
  cases p with
  | none => exact ⟨rfl, UInt64.le_refl _, Nat.le_refl _, rfl⟩
  | some prev => simp only [postRecordTransient]; split; · exact ⟨rfl, u64_le_max_left _ _, Nat.le_max_left _ _, rfl⟩
                 · exact ⟨rfl, UInt64.le_refl _, Nat.le_refl _, rfl⟩
private theorem postHandleEvict_ok_spec (s : PostServer) (vid : VaultID) (minEp : UInt64) (now : Time)
    (hs : Bool) (vic : Option VaultID) (hne : minEp ≠ 0) (hst : (postHandleEvict s vid minEp now hs vic).2 = .ok) :
    (postHandleEvict s vid minEp now hs vic).1.ioTimeout = s.ioTimeout ∧
    ∃ b', (postHandleEvict s vid minEp now hs vic).1.minEpochs vid = some b' ∧ minEp ≤ b'.minEpoch ∧ b'.updatedAt = now := by
  unfold postHandleEvict at hst ⊢; rw [beq_false_of_ne hne] at hst ⊢; simp only [Bool.false_eq_true, ↓reduceIte] at hst ⊢
  cases hm : s.minEpochs vid with
  | some prev =>
    refine ⟨rfl, postUpdateBarrier prev minEp now, by simp [fset], ?_, ?_⟩
    · unfold postUpdateBarrier; dsimp only; split <;> exact u64_le_max_left minEp prev.minEpoch
    · unfold postUpdateBarrier; dsimp only; split <;> rfl
  | none => rw [hm] at hst; cases hs with | false => simp at hst | true => exact ⟨rfl, ⟨minEp, 0, false, 0, now⟩, by simp [fset], UInt64.le_refl _, rfl⟩

theorem slot_inv_preserved (s : PostServer) (diskEpoch : VaultID → UInt64) (hwf : WellFormed s diskEpoch)
    (vid : VaultID) (ep : UInt64) (ttl : Nat) (now : Time) (hasSlot : Bool) (victim : Option VaultID)
    (hvic : ∀ v, victim = some v → s.entries v = none) :
    (∀ x, ((postHandleStore s vid ep ttl now hasSlot victim).1.entries x).isSome = true →
          ((postHandleStore s vid ep ttl now hasSlot victim).1.minEpochs x).isSome = true) ∧
    (∀ x, ((postHandleEvictAll s now).1.entries x).isSome = true → ((postHandleEvictAll s now).1.minEpochs x).isSome = true) := by
  refine ⟨?_, fun _ h => by simp [postHandleEvictAll] at h⟩
  intro x hx; unfold postHandleStore at hx ⊢; cases hm : s.minEpochs vid with
  | some b =>
    simp only [hm] at hx ⊢; by_cases hblk : blocksEpoch b ep now = true
    · simp only [hblk, ↓reduceIte] at hx ⊢; exact hwf.slotInv x hx
    · simp only [hblk, Bool.false_eq_true, ↓reduceIte] at hx ⊢
      by_cases hxv : x = vid; · subst hxv; simp [fset]
      · simp only [fset, hxv, ↓reduceIte] at hx ⊢; exact hwf.slotInv x hx
  | none =>
    simp only [hm, Bool.false_eq_true, ↓reduceIte] at hx ⊢; cases hasSlot
    · exact hwf.slotInv x hx
    · simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hx ⊢
      by_cases hxv : x = vid; · subst hxv; simp [fset]
      · simp only [fset, hxv, ↓reduceIte] at hx ⊢; cases victim with
        | none => exact hwf.slotInv x hx
        | some v => have hne : x ≠ v := fun heq => by subst heq; rw [hvic x rfl] at hx; cases hx
                    simp only [fdel, hne, ↓reduceIte]; exact hwf.slotInv x hx

/-- Post-Fix Theorem 1 (Item 1): `handleEvictAll` NEVER permanently wedges `Vault.Unlock(vid)` —
    for ALL `diskEpoch vid : UInt64` (incl. `0` & `maxU64`), even across repeated `EvictAll` calls
    under monotonic time (`b0.blockUntil ≤ t0 + ioTimeout`), `postHandleStore` succeeds once `t ≥ t0 + ioTimeout`. -/
theorem evictAll_never_wedges_reunlock (s : PostServer) (diskEpoch : VaultID → UInt64)
    (hwf : WellFormed s diskEpoch) (vid : VaultID) (b0 : PostBarrier) (hb0 : s.minEpochs vid = some b0)
    (t0 t : Time) (hmono : b0.hasTransientBlock = true → b0.blockUntil ≤ t0 + s.ioTimeout)
    (ht : t0 + s.ioTimeout ≤ t) (ttl : Nat) (hs : Bool) (vic : Option VaultID) :
    (postHandleEvictAll s t0).2 = .ok ∧
    (postHandleStore (postHandleEvictAll s t0).1 vid (diskEpoch vid) ttl t hs vic).2 = .ok := by
  refine ⟨rfl, ?_⟩; unfold postHandleEvictAll postHandleStore
  have hleDisk : b0.minEpoch ≤ diskEpoch vid := hwf.diskInv vid b0 hb0
  have hnotLt : ¬ (t < t0 + s.ioTimeout) := Nat.not_lt.mpr ht
  cases he : s.entries vid with
  | none => cases htr : b0.hasTransientBlock with
    | false => simp only [he, hb0, blocksEpoch, htr, Bool.false_and, Bool.or_false, u64_not_lt hleDisk, decide_false, Bool.false_eq_true, ↓reduceIte]
    | true => have hnb : ¬ (t < b0.blockUntil) := Nat.not_lt.mpr (Nat.le_trans (hmono htr) ht)
              simp only [he, hb0, blocksEpoch, htr, hnb, u64_not_lt hleDisk, decide_false, Bool.and_false, Bool.false_and, Bool.or_self, Bool.false_eq_true, ↓reduceIte]
  | some e =>
    have hmax : u64Max e.epoch b0.minEpoch = b0.minEpoch := u64_max_of_le (hwf.epochInv vid e b0 he hb0)
    have hnb : blocksEpoch (postRecordTransient (some b0) s.ioTimeout e.epoch t0) (diskEpoch vid) t = false := by
      simp only [postRecordTransient, blocksEpoch]; split
      · rename_i hcond
        have hnotMax : ¬ (t < max (t0 + s.ioTimeout) b0.blockUntil) := Nat.not_lt.mpr (Nat.max_le.mpr ⟨ht, Nat.le_trans (hmono (Bool.and_eq_true _ _ |>.mp hcond).1) ht⟩)
        simp only [hmax, u64_not_lt hleDisk, hnotMax, decide_false, Bool.and_false, Bool.false_and, Bool.or_self]
      · simp only [hmax, u64_not_lt hleDisk, hnotLt, decide_false, Bool.and_false, Bool.false_and, Bool.or_self]
    simp only [he, hb0, hnb, Bool.false_eq_true, ↓reduceIte]

theorem barrier_resurrection_free (s : PostServer) :
    (∀ vid minEp reqEp t0 t ttl hs1 vic1 hs2 vic2, minEp ≠ 0 → reqEp < minEp → (postHandleEvict s vid minEp t0 hs1 vic1).2 = .ok →
      postHandleStore (postHandleEvict s vid minEp t0 hs1 vic1).1 vid reqEp ttl t hs2 vic2 = ((postHandleEvict s vid minEp t0 hs1 vic1).1, .stale)) ∧
    (∀ vid e reqEp t0 t ttl hs vic, s.entries vid = some e → reqEp ≤ e.epoch → t < t0 + s.ioTimeout →
      (postHandleEvictAll s t0).2 = .ok ∧ postHandleStore (postHandleEvictAll s t0).1 vid reqEp ttl t hs vic = ((postHandleEvictAll s t0).1, .stale)) := by
  constructor
  · intro vid minEp reqEp t0 t ttl hs1 vic1 hs2 vic2 hne hlt hst
    rcases (postHandleEvict_ok_spec s vid minEp t0 hs1 vic1 hne hst).2 with ⟨b', hgb', hle', _⟩
    have hlt' : reqEp < b'.minEpoch := UInt64.lt_iff_toNat_lt.mpr (Nat.lt_of_lt_of_le (UInt64.lt_iff_toNat_lt.mp hlt) (UInt64.le_iff_toNat_le.mp hle'))
    unfold postHandleStore; rw [hgb']; simp [blocksEpoch, hlt']
  · intro vid e reqEp t0 t ttl hs vic he hle hlt
    rcases postRecordTransient_spec (s.minEpochs vid) s.ioTimeout e.epoch t0 with ⟨htr, hup, hunt, _⟩
    have hblk : blocksEpoch (postRecordTransient (s.minEpochs vid) s.ioTimeout e.epoch t0) reqEp t = true := by
      unfold blocksEpoch; simp [htr, Nat.lt_of_lt_of_le hlt hunt, UInt64.le_trans hle hup]
    exact ⟨rfl, by unfold postHandleEvictAll postHandleStore; simp only [he, hblk, ↓reduceIte]⟩

theorem inactive_retention_window_preserved (s : PostServer) (vid : VaultID) (tDeact t : Time) (ht : t < tDeact + s.ioTimeout) :
    (∀ b' ep, postOnEntryDeactivated s.minEpochs vid tDeact vid = some b' → blocksEpoch b' ep t = true →
      postCanEvictInactive ({ s with entries := fdel s.entries vid, minEpochs := postOnEntryDeactivated s.minEpochs vid tDeact }) vid t = false) ∧
    (∀ minEp hs vic, minEp ≠ 0 → (postHandleEvict s vid minEp tDeact hs vic).2 = .ok →
      postCanEvictInactive (postHandleEvict s vid minEp tDeact hs vic).1 vid t = false) ∧
    (∀ e, s.entries vid = some e → postCanEvictInactive (postHandleEvictAll s tDeact).1 vid t = false) := by
  refine ⟨?_, ?_, ?_⟩
  · intro b' ep hgb' hblk
    have hupd : b'.updatedAt = tDeact := by
      unfold postOnEntryDeactivated at hgb'; cases hm : s.minEpochs vid with
      | none => simp [hm] at hgb'
      | some b =>
        simp only [hm] at hgb'
        by_cases h1 : (b.hasTransientBlock && !decide (tDeact < b.blockUntil)) = true
        · simp only [h1, ↓reduceIte, Bool.not_false, Bool.and_true, beq_iff_eq] at hgb'
          by_cases h2 : b.minEpoch = 0; · simp [h2, fdel] at hgb'
          · simp [h2, fset] at hgb'; subst hgb'; rfl
        · simp only [h1, Bool.and_eq_true, beq_iff_eq, Bool.not_eq_true'] at hgb'
          by_cases h2 : b.minEpoch = 0 ∧ b.hasTransientBlock = false; · simp [h2, fdel] at hgb'
          · simp [h2, fset] at hgb'; subst hgb'; rfl
    unfold blocksEpoch at hblk; simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at hblk
    unfold postCanEvictInactive; simp only [hgb']
    rcases hblk with hlt | ⟨⟨htr, htlt⟩, _⟩
    · have hne0 : b'.minEpoch ≠ 0 := fun h0 => absurd (h0 ▸ hlt) (u64_not_lt (UInt64.le_iff_toNat_le.mpr (Nat.zero_le _)))
      simp [beq_false_of_ne hne0, hupd, ht]
    · simp [htr, htlt]
  · intro minEp hs vic hne hst
    rcases postHandleEvict_ok_spec s vid minEp tDeact hs vic hne hst with ⟨hio, b', hgb', hle', hupd'⟩
    have hne' : b'.minEpoch ≠ 0 := fun h0 => by
      have hle0 := UInt64.le_iff_toNat_le.mp (h0 ▸ hle'); simp only [UInt64.toNat_zero] at hle0
      have hpos := Nat.pos_of_ne_zero (fun h => hne (UInt64.toNat_inj.mp h)); omega
    unfold postCanEvictInactive; rw [hgb', hio]; simp [beq_false_of_ne hne', hupd', ht]
  · intro e he
    rcases postRecordTransient_spec (s.minEpochs vid) s.ioTimeout e.epoch tDeact with ⟨htr, _, hunt, _⟩
    unfold postHandleEvictAll postCanEvictInactive; simp only [he, htr, Nat.lt_of_lt_of_le ht hunt, decide_true, Bool.and_true, Bool.not_true, Bool.and_false, Bool.false_and]

/-! ### 4. Algebraic Injectivity (`offline/format.go`: `itemAAD` & `itemsDirNameForGen*`) -/

def digitChar (d : Nat) : Char := Char.ofNat (48 + d)
def natToDigitsFuel : Nat → Nat → List Char → List Char
  | 0, _, acc => acc | _ + 1, 0, acc => acc
  | fuel + 1, n + 1, acc => natToDigitsFuel fuel ((n + 1) / 10) (digitChar ((n + 1) % 10) :: acc)
def formatUint64 (n : UInt64) : List Char := if n.toNat == 0 then ['0'] else natToDigitsFuel n.toNat n.toNat []
abbrev isAsciiDigit (c : Char) : Prop := 48 ≤ c.toNat ∧ c.toNat ≤ 57
private theorem digitChar_toNat (d : Nat) (hd : d < 10) : (digitChar d).toNat = 48 + d := by
  unfold digitChar Char.ofNat; split
  · simp [Char.ofNatAux, Char.toNat, UInt32.toNat]; omega
  · rename_i hinv; exact absurd (Or.inl (by omega) : (48 + d).isValidChar) hinv
private theorem natToDigitsFuel_all_digits (fuel n : Nat) (acc : List Char) (hacc : ∀ c ∈ acc, isAsciiDigit c) :
    ∀ c ∈ natToDigitsFuel fuel n acc, isAsciiDigit c := by
  induction fuel generalizing n acc with
  | zero => exact hacc
  | succ f ih => cases n with | zero => exact hacc | succ k =>
    apply ih ((k + 1) / 10) _ (fun c hc => ?_); rcases List.mem_cons.mp hc with rfl | hm
    · have hlt : (k + 1) % 10 < 10 := Nat.mod_lt _ (by omega); rw [isAsciiDigit, digitChar_toNat _ hlt]; omega
    · exact hacc c hm
theorem formatUint64_all_digits (n : UInt64) : ∀ c ∈ formatUint64 n, isAsciiDigit c := by
  unfold formatUint64; split; · intro c hc; simp at hc; subst hc; decide
  · exact natToDigitsFuel_all_digits n.toNat n.toNat [] (fun _ h => nomatch h)
private def evalDigits (acc : Nat) : List Char → Nat | [] => acc | c :: cs => evalDigits (acc * 10 + (c.toNat - 48)) cs
private theorem evalDigits_append (acc : Nat) (xs ys : List Char) : evalDigits acc (xs ++ ys) = evalDigits (evalDigits acc xs) ys := by
  induction xs generalizing acc with | nil => rfl | cons _ _ ih => exact ih _
private theorem natToDigitsFuel_append (fuel n : Nat) (acc : List Char) : natToDigitsFuel fuel n acc = natToDigitsFuel fuel n [] ++ acc := by
  induction fuel generalizing n acc with
  | zero => simp [natToDigitsFuel]
  | succ f ih => cases n with | zero => simp [natToDigitsFuel] | succ k =>
    simp only [natToDigitsFuel]; rw [ih ((k + 1) / 10) (digitChar ((k + 1) % 10) :: acc), ih ((k + 1) / 10) [digitChar ((k + 1) % 10)], List.append_assoc]; rfl
private theorem evalDigits_natToDigitsFuel (fuel n : Nat) (h : n ≤ fuel) : evalDigits 0 (natToDigitsFuel fuel n []) = n := by
  induction fuel generalizing n with
  | zero => cases n with | zero => rfl | succ _ => omega
  | succ f ih => cases n with | zero => rfl | succ k =>
    show evalDigits 0 (natToDigitsFuel f ((k + 1) / 10) [digitChar ((k + 1) % 10)]) = k + 1
    rw [natToDigitsFuel_append, evalDigits_append, ih ((k + 1) / 10) (by omega)]
    have hlt : (k + 1) % 10 < 10 := Nat.mod_lt _ (by omega)
    show ((k + 1) / 10) * 10 + ((digitChar ((k + 1) % 10)).toNat - 48) = k + 1; rw [digitChar_toNat _ hlt]; omega
theorem formatUint64_injective {a b : UInt64} (h : formatUint64 a = formatUint64 b) : a = b := by
  have hev : ∀ x : UInt64, evalDigits 0 (formatUint64 x) = x.toNat := fun x => by
    unfold formatUint64; split
    · rename_i hz; have h0 : evalDigits 0 ['0'] = 0 := rfl; rw [h0, beq_iff_eq.mp hz]
    · exact evalDigits_natToDigitsFuel x.toNat x.toNat (Nat.le_refl _)
  exact UInt64.toNat_inj.mp (by rw [← hev a, ← hev b, h])
theorem list_split_unique {α : Type} {sep : α} {a1 b1 a2 b2 : List α} (h1 : sep ∉ a1) (h2 : sep ∉ a2)
    (heq : a1 ++ sep :: b1 = a2 ++ sep :: b2) : a1 = a2 ∧ b1 = b2 := by
  induction a1 generalizing a2 with
  | nil => cases a2 with | nil => simp at heq; exact ⟨rfl, heq⟩ | cons x xs => simp only [List.nil_append, List.cons_append, List.cons.injEq] at heq; exact absurd (heq.1 ▸ List.Mem.head xs) h2
  | cons x xs ih => cases a2 with
    | nil => simp only [List.cons_append, List.nil_append, List.cons.injEq] at heq; exact absurd (heq.1.symm ▸ List.Mem.head xs) h1
    | cons y ys => simp only [List.cons_append, List.cons.injEq] at heq
                   rcases ih (fun hm => h1 (List.Mem.tail _ hm)) (fun hm => h2 (List.Mem.tail _ hm)) heq.2 with ⟨hxy, hbb⟩; exact ⟨by rw [heq.1, hxy], hbb⟩

/-- Upstream `secret.Ref` contract (`core/domain/secret/ref.go (NewRef / isValidRefSegment)`). -/
structure Ref where
  store : List Char
  item : List Char
  deriving DecidableEq, Repr
def ValidRef (r : Ref) : Prop := '/' ∉ r.store ∧ ':' ∉ r.store ∧ '/' ∉ r.item ∧ ':' ∉ r.item
def refString (r : Ref) : List Char := r.store ++ '/' :: r.item
def itemAADPrefix : List Char := ['x','o','p','s','-','v','a','u','l','t','-','v','2',':','i','t','e','m',':']
def genPrefix : List Char := ['g','e','n','-']
def itemsDirDefault : List Char := ['i','t','e','m','s']
def itemsDirGenPrefix : List Char := ['i','t','e','m','s','-','g','e','n','-']
def itemAAD (gen : UInt64) (r : Ref) : List Char :=
  if gen == 0 then itemAADPrefix ++ refString r else itemAADPrefix ++ (genPrefix ++ formatUint64 gen ++ ':' :: refString r)
def itemsDirNameForGen (gen : UInt64) : List Char := if gen == 0 then itemsDirDefault else itemsDirGenPrefix ++ formatUint64 gen
def itemsDirNameForGenSlot (gen : UInt64) (txHex : List Char) : List Char := itemsDirGenPrefix ++ (formatUint64 gen ++ '-' :: txHex)

theorem itemAAD_injective {g1 g2 : UInt64} {r1 r2 : Ref}
    (hr1 : ValidRef r1) (hr2 : ValidRef r2) (heq : itemAAD g1 r1 = itemAAD g2 r2) : g1 = g2 ∧ r1 = r2 := by
  have hRefInj : ∀ {a b : Ref}, ValidRef a → ValidRef b → refString a = refString b → a = b := fun {a b} ha hb h => by
    rcases a with ⟨s1, i1⟩; rcases b with ⟨s2, i2⟩; rcases list_split_unique ha.1 hb.1 h with ⟨rfl, rfl⟩; rfl
  have hNoColonRef : ∀ r, ValidRef r → ':' ∉ refString r := fun r hr hm => by
    rcases List.mem_append.mp hm with h | h; · exact hr.2.1 h
    · rcases List.mem_cons.mp h with h1 | h2; · exact absurd h1 (by decide)
      · exact hr.2.2.2 h2
  have hNoColonGen : ∀ g, ':' ∉ (genPrefix ++ formatUint64 g) := fun g hm => by
    rcases List.mem_append.mp hm with h | h; · exact absurd h (by decide)
    · exact absurd (formatUint64_all_digits g ':' h) (by decide)
  unfold itemAAD at heq; split at heq <;> split at heq
  · exact ⟨(beq_iff_eq.mp ‹_›).trans (beq_iff_eq.mp ‹_›).symm, hRefInj hr1 hr2 (List.append_cancel_left heq)⟩
  · exact absurd ((List.append_cancel_left heq) ▸ List.mem_append_right _ (List.Mem.head _)) (hNoColonRef r1 hr1)
  · exact absurd ((List.append_cancel_left heq).symm ▸ List.mem_append_right _ (List.Mem.head _)) (hNoColonRef r2 hr2)
  · rcases list_split_unique (hNoColonGen g1) (hNoColonGen g2) (List.append_cancel_left heq) with ⟨hg, hr⟩
    exact ⟨formatUint64_injective (List.append_cancel_left hg), hRefInj hr1 hr2 hr⟩

theorem itemsDir_disjoint_and_injective :
    (∀ g1 g2 : UInt64, itemsDirNameForGen g1 = itemsDirNameForGen g2 → g1 = g2) ∧
    (∀ g1 g2 : UInt64, ∀ tx : List Char, itemsDirNameForGen g1 ≠ itemsDirNameForGenSlot g2 tx) ∧
    (∀ g1 g2 : UInt64, ∀ tx1 tx2 : List Char, itemsDirNameForGenSlot g1 tx1 = itemsDirNameForGenSlot g2 tx2 → g1 = g2 ∧ tx1 = tx2) := by
  have hNoDash : ∀ g, '-' ∉ formatUint64 g := fun g hm => absurd (formatUint64_all_digits g '-' hm) (by decide)
  refine ⟨?_, ?_, ?_⟩
  · intro g1 g2 heq; unfold itemsDirNameForGen at heq; split at heq <;> split at heq
    · exact (beq_iff_eq.mp ‹_›).trans (beq_iff_eq.mp ‹_›).symm
    · have hlen := congrArg List.length heq; simp [itemsDirDefault, itemsDirGenPrefix] at hlen
    · have hlen := congrArg List.length heq; simp [itemsDirDefault, itemsDirGenPrefix] at hlen
    · exact formatUint64_injective (List.append_cancel_left heq)
  · intro g1 g2 tx heq; unfold itemsDirNameForGen itemsDirNameForGenSlot at heq; split at heq
    · have hlen := congrArg List.length heq; simp [itemsDirDefault, itemsDirGenPrefix] at hlen
    · exact hNoDash g1 ((List.append_cancel_left heq) ▸ List.mem_append_right _ (List.Mem.head _))
  · intro g1 g2 tx1 tx2 heq
    rcases list_split_unique (hNoDash g1) (hNoDash g2) (List.append_cancel_left heq) with ⟨hg, htx⟩
    exact ⟨formatUint64_injective hg, htx⟩

end XOps.VaultAgent

#print axioms XOps.VaultAgent.evictAll_wedges_unlock
#print axioms XOps.VaultAgent.maxUint64_barrier_bypass
#print axioms XOps.VaultAgent.epoch0_partial_wipe_resurrection
#print axioms XOps.VaultAgent.stale_updatedAt_0ms_eviction
#print axioms XOps.VaultAgent.slot_inv_preserved
#print axioms XOps.VaultAgent.evictAll_never_wedges_reunlock
#print axioms XOps.VaultAgent.barrier_resurrection_free
#print axioms XOps.VaultAgent.inactive_retention_window_preserved
#print axioms XOps.VaultAgent.itemAAD_injective
#print axioms XOps.VaultAgent.itemsDir_disjoint_and_injective
