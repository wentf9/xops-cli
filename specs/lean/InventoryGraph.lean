/-! # InventoryGraph: Prune/Rollback Fixed Point, MCP Rename Policy & Bounded Derived IDs
Standalone Lean 4 formal falsification & soundness spec (pure stdlib) for Slice 3A:
1. `resolvePruneNodesFixedPoint` (`import_prune.go`)  2. `import_sync` prune/rollback (`import_sync*.go`)
3. `CheckGuardrailRenamePolicy` (`invmutate/guard.go`) 4. `FormatBoundedDerivedID`/`AllocateBoundedDerivedID` (`derived_id.go`) -/
namespace XOps.InventoryGraph

/-! ## 1. `resolvePruneNodesFixedPoint` Monotonicity & Greatest-Safe-Prune -/
structure HostRec where
  id : Nat
  aliases : List Nat
  deriving DecidableEq, Repr
structure NodeRec where
  id : Nat
  hostRef : Nat
  identRef : Nat
  aliases : List Nat
  jumpHops : List Nat
  parent : Option Nat
  deriving DecidableEq, Repr
def hostNames (h : HostRec) : List Nat := h.id :: h.aliases
def nodeNames (n : NodeRec) : List Nat := n.id :: n.aliases
def namesDisjoint (a b : List Nat) : Bool := a.all fun x => !b.contains x
def nodeRefsTarget (src tgt : NodeRec) : Bool := src.jumpHops.any (fun h => tgt.id == h || tgt.aliases.contains h) || src.parent == some tgt.id
def referencedBySurviving (nodes : List NodeRec) (T : List Nat) (tgt : NodeRec) : Bool := nodes.any fun src => !T.contains src.id && nodeRefsTarget src tgt
def SafePruneSet (nodes : List NodeRec) (cand : NodeRec → Bool) (P : List Nat) : Prop := (∀ x ∈ P, ∃ n ∈ nodes, n.id = x ∧ cand n = true) ∧ (∀ n ∈ nodes, n.id ∉ P → ∀ m ∈ nodes, m.id ∈ P → nodeRefsTarget n m = false)
def initialTentative (nodes : List NodeRec) (cand : NodeRec → Bool) : List Nat := (nodes.filter cand).map (·.id)
def pruneStep (nodes : List NodeRec) (T : List Nat) : List Nat := T.filter fun id => match nodes.find? (fun n => n.id == id) with | some n => !referencedBySurviving nodes T n | none => false
def iterPrune (nodes : List NodeRec) : Nat → List Nat → List Nat | 0, T => T | k + 1, T => iterPrune nodes k (pruneStep nodes T)
def resolvePruneFixedPoint (nodes : List NodeRec) (cand : NodeRec → Bool) : List Nat := iterPrune nodes nodes.length (initialTentative nodes cand)
theorem pruneStep_subset (nodes : List NodeRec) (T : List Nat) : ∀ x ∈ pruneStep nodes T, x ∈ T := fun _ hx => (List.mem_filter.mp hx).1
theorem pruneStep_mono (nodes : List NodeRec) {T₁ T₂ : List Nat} (hsub : ∀ x ∈ T₁, x ∈ T₂) : ∀ x ∈ pruneStep nodes T₁, x ∈ pruneStep nodes T₂ := by
  intro x hx; have ⟨hx1, hok⟩ := List.mem_filter.mp hx; refine List.mem_filter.mpr ⟨hsub x hx1, ?_⟩
  cases hf : nodes.find? (fun n => n.id == x) with | none => rw [hf] at hok; cases hok | some n =>
    rw [hf] at hok; simp only [Bool.not_eq_true'] at hok ⊢; cases hr : referencedBySurviving nodes T₂ n; · rfl
    · rcases List.any_eq_true.mp hr with ⟨src, hsrc, hc⟩; simp only [Bool.and_eq_true, Bool.not_eq_true', List.contains_eq_mem, decide_eq_false_iff_not] at hc
      have h1 : referencedBySurviving nodes T₁ n = true := List.any_eq_true.mpr ⟨src, hsrc, by simp [hc.2]; exact fun hm => hc.1 (hsub src.id hm)⟩; rw [h1] at hok; cases hok
private theorem iterPrune_subset (nodes : List NodeRec) : ∀ k T x, x ∈ iterPrune nodes k T → x ∈ T
  | 0, _, _, hx => hx | k + 1, T, x, hx => pruneStep_subset nodes T x (iterPrune_subset nodes k _ x hx)
private theorem iterPrune_fp_eq (nodes : List NodeRec) (T : List Nat) (h : pruneStep nodes T = T) : ∀ k, iterPrune nodes k T = T
  | 0 => rfl | k + 1 => by simp [iterPrune, h, iterPrune_fp_eq nodes T h k]
private theorem length_filter_lt_of_ne {p : α → Bool} : ∀ {xs : List α}, xs.filter p ≠ xs → (xs.filter p).length < xs.length
  | [], h => absurd rfl h
  | a :: as, h => by cases hpa : p a with
    | false => simp only [List.filter_cons, hpa, Bool.false_eq_true, ↓reduceIte, List.length_cons]; have := List.length_filter_le p as; omega
    | true => have hne : as.filter p ≠ as := fun heq => h (by simp [hpa, heq]); have := length_filter_lt_of_ne hne; simp only [List.filter_cons, hpa, ↓reduceIte, List.length_cons]; omega
private theorem iterPrune_stabilizes (nodes : List NodeRec) : ∀ k T, T.length ≤ k → pruneStep nodes (iterPrune nodes k T) = iterPrune nodes k T
  | 0, [], _ => rfl | 0, _ :: _, h => by simp at h
  | k + 1, T, h => by by_cases hfp : pruneStep nodes T = T; · rw [iterPrune, hfp, iterPrune_fp_eq nodes T hfp k, hfp]
                      · have hlt : (pruneStep nodes T).length < T.length := length_filter_lt_of_ne hfp; exact iterPrune_stabilizes nodes k (pruneStep nodes T) (by omega)
private theorem find_unique_id : ∀ {nodes : List NodeRec} {t : NodeRec}, nodes.Pairwise (fun a b => a.id ≠ b.id) → t ∈ nodes → nodes.find? (fun n => n.id == t.id) = some t
  | [], _, _, h => nomatch h | a :: as, t, .cons hne hpw, hm => by rcases List.mem_cons.mp hm with rfl | htail; · simp [List.find?]
                                                                   · simp [List.find?, beq_false_of_ne (hne t htail), find_unique_id hpw htail]
theorem resolvePruneFixedPoint_safe (nodes : List NodeRec) (cand : NodeRec → Bool) (huniq : nodes.Pairwise (fun a b => a.id ≠ b.id)) :
    SafePruneSet nodes cand (resolvePruneFixedPoint nodes cand) := by
  have hfp : pruneStep nodes (resolvePruneFixedPoint nodes cand) = resolvePruneFixedPoint nodes cand :=
    iterPrune_stabilizes nodes nodes.length _ (by unfold initialTentative; rw [List.length_map]; exact List.length_filter_le _ _)
  refine ⟨fun x hx => ?_, fun src hsrc hsrcNot tgt htgt htgtIn => ?_⟩
  · rcases List.mem_map.mp (iterPrune_subset nodes nodes.length _ x hx) with ⟨n, hn, rfl⟩; have ⟨hmem, hc⟩ := List.mem_filter.mp hn; exact ⟨n, hmem, rfl, hc⟩
  · have hok := (List.mem_filter.mp (hfp.symm ▸ htgtIn)).2; rw [find_unique_id huniq htgt] at hok; simp only [Bool.not_eq_true'] at hok; cases hrt : nodeRefsTarget src tgt; · rfl
    · have hs : referencedBySurviving nodes (resolvePruneFixedPoint nodes cand) tgt = true := List.any_eq_true.mpr ⟨src, hsrc, by simp [hrt, hsrcNot]⟩; rw [hs] at hok; cases hok
theorem resolvePruneFixedPoint_greatest (nodes : List NodeRec) (cand : NodeRec → Bool) (huniq : nodes.Pairwise (fun a b => a.id ≠ b.id))
    {S : List Nat} (hsafe : SafePruneSet nodes cand S) : ∀ x ∈ S, x ∈ resolvePruneFixedPoint nodes cand := by
  have hstep : ∀ T, (∀ x ∈ S, x ∈ T) → ∀ x ∈ S, x ∈ pruneStep nodes T := fun T hST x hx => by
    rcases hsafe.1 x hx with ⟨tgt, htgt, rfl, _⟩; refine List.mem_filter.mpr ⟨hST tgt.id hx, ?_⟩; rw [find_unique_id huniq htgt]; simp only [Bool.not_eq_true']; cases hr : referencedBySurviving nodes T tgt; · rfl
    · rcases List.any_eq_true.mp hr with ⟨src, hsrc, hc⟩; simp only [Bool.and_eq_true, Bool.not_eq_true', List.contains_eq_mem, decide_eq_false_iff_not] at hc
      have hf := hsafe.2 src hsrc (fun hm => hc.1 (hST src.id hm)) tgt htgt hx; rw [hf] at hc; cases hc.2
  have hiter : ∀ k T, (∀ x ∈ S, x ∈ T) → ∀ x ∈ S, x ∈ iterPrune nodes k T := by intro k; induction k with | zero => exact fun _ h => h | succ k ih => exact fun T h => ih _ (hstep T h)
  exact hiter nodes.length _ fun x hx => by rcases hsafe.1 x hx with ⟨n, hn, rfl, hc⟩; exact List.mem_map.mpr ⟨n, List.mem_filter.mpr ⟨hn, hc⟩, rfl⟩

/-! ## 2. `import_sync` Prune/Rollback Ordering & Convergent Fixed Point -/
structure Graph where
  hosts : List HostRec
  idents : List Nat
  nodes : List NodeRec
  deriving DecidableEq, Repr
structure PendingOp (α : Type) where
  key : Nat
  isAdd : Bool
  rolled : Bool
  next : α
  deriving DecidableEq, Repr
structure SyncState where
  existing : Graph
  unmatchedN : List Nat
  unmatchedH : List Nat
  unmatchedI : List Nat
  nPend : List (PendingOp NodeRec)
  hPend : List (PendingOp HostRec)
  deriving DecidableEq, Repr
def ValidGraph (g : Graph) : Prop :=
  g.hosts.Pairwise (fun a b => namesDisjoint (hostNames a) (hostNames b) = true) ∧ g.nodes.Pairwise (fun a b => namesDisjoint (nodeNames a) (nodeNames b) = true) ∧
  (∀ n ∈ g.nodes, ∃ h ∈ g.hosts, h.id = n.hostRef) ∧ (∀ n ∈ g.nodes, n.identRef ∈ g.idents) ∧
  (∀ n ∈ g.nodes, ∀ hop ∈ n.jumpHops, ∃ t ∈ g.nodes, hop ∈ nodeNames t) ∧ (∀ n ∈ g.nodes, ∀ p, n.parent = some p → ∃ t ∈ g.nodes, t.id = p)
def applyPending (idOf : α → Nat) (base : List α) (ops : List (PendingOp α)) : List α :=
  (base.map fun x => match ops.find? (fun op => !op.isAdd && op.key == idOf x && !op.rolled) with | some op => op.next | none => x) ++ (ops.filter fun op => op.isAdd && !op.rolled).map (·.next)
def liveNodes (st : SyncState) : List NodeRec := applyPending (·.id) st.existing.nodes st.nPend
def liveHosts (st : SyncState) : List HostRec := applyPending (·.id) st.existing.hosts st.hPend
def specPruneNodes (st : SyncState) : List Nat := resolvePruneFixedPoint (liveNodes st) (fun n => st.unmatchedN.contains n.id)
def survivingNodes (st : SyncState) (pN : List Nat) : List NodeRec := (liveNodes st).filter fun n => !pN.contains n.id
def specPruneHosts (st : SyncState) (sN : List NodeRec) : List Nat := st.unmatchedH.filter fun hid => !sN.any fun n => n.hostRef == hid
def survivingHosts (st : SyncState) (pH : List Nat) : List HostRec := (liveHosts st).filter fun h => !pH.contains h.id
def pruneIdents (st : SyncState) (sN : List NodeRec) : List Nat := st.existing.idents.filter fun iid => !st.unmatchedI.contains iid || sN.any fun n => n.identRef == iid
def scanAliasConflict (namesOf : α → List Nat) : List (List Nat) → List (PendingOp α) → Option Nat
  | _, [] => none | seen, op :: rest => if op.rolled then scanAliasConflict namesOf seen rest else if seen.any (fun b => !namesDisjoint (namesOf op.next) b) then some op.key else scanAliasConflict namesOf (namesOf op.next :: seen) rest
def findAliasRollback (idOf : α → Nat) (namesOf : α → List Nat) (surv : List α) (ops : List (PendingOp α)) : Option Nat :=
  let active := (ops.filter (!·.rolled)).map (·.key); scanAliasConflict namesOf ((surv.filter fun x => !active.contains (idOf x)).map namesOf) ops
def findMissingHostRollback (st : SyncState) (sH : List HostRec) : Option Nat := (st.nPend.find? fun op => !op.rolled && !sH.any (fun h => h.id == op.next.hostRef)).map (·.key)
def markRolled (k : Nat) : List (PendingOp α) → List (PendingOp α) | [] => [] | op :: rest => (if op.key == k && !op.rolled then { op with rolled := true } else op) :: markRolled k rest
def unrolledCount (st : SyncState) : Nat := (st.nPend.filter (!·.rolled)).length + (st.hPend.filter (!·.rolled)).length
def preFixFinalize (st : SyncState) : Graph :=
  let pN := specPruneNodes st
  let st1 := match findAliasRollback (·.id) nodeNames (survivingNodes st pN) st.nPend with | some k => { st with nPend := markRolled k st.nPend } | none => st
  let sN1 := survivingNodes st1 pN; let pH := specPruneHosts st1 sN1; let fI := pruneIdents st1 sN1
  let st2 := match findAliasRollback (·.id) hostNames (survivingHosts st1 pH) st1.hPend with | some k => { st1 with hPend := markRolled k st1.hPend } | none => st1
  let st3 := match findMissingHostRollback st2 (survivingHosts st2 pH) with | some k => { st2 with nPend := markRolled k st2.nPend } | none => st2
  ⟨survivingHosts st3 pH, fI, survivingNodes st3 pN⟩
def convergeStep (st : SyncState) : Option SyncState :=
  match findAliasRollback (·.id) nodeNames (survivingNodes st (specPruneNodes st)) st.nPend with
  | some k => some { st with nPend := markRolled k st.nPend }
  | none => match findAliasRollback (·.id) hostNames (survivingHosts st (specPruneHosts st (survivingNodes st (specPruneNodes st)))) st.hPend with
    | some k => some { st with hPend := markRolled k st.hPend }
    | none => (findMissingHostRollback st (survivingHosts st (specPruneHosts st (survivingNodes st (specPruneNodes st))))).map fun k => { st with nPend := markRolled k st.nPend }
def convergeLoop : Nat → SyncState → SyncState | 0, st => st | k + 1, st => match convergeStep st with | some st' => convergeLoop k st' | none => st
def postFixConverged (st : SyncState) : SyncState := convergeLoop (unrolledCount st + 1) st
def postFixFinalize (st : SyncState) : Graph := let sc := postFixConverged st; let pN := specPruneNodes sc; let sN := survivingNodes sc pN; ⟨survivingHosts sc (specPruneHosts sc sN), pruneIdents sc sN, sN⟩
def validGraphBool (g : Graph) : Bool := g.nodes.all fun n => g.hosts.any (fun h => h.id == n.hostRef) && g.idents.contains n.identRef &&
  n.jumpHops.all (fun hop => g.nodes.any fun t => (nodeNames t).contains hop) && match n.parent with | none => true | some p => g.nodes.any (fun t => t.id == p)
private def exAliasRB : SyncState := ⟨⟨[⟨1, []⟩, ⟨2, [99]⟩], [10], [⟨100, 1, 10, [], [], none⟩, ⟨101, 1, 10, [], [100], none⟩, ⟨102, 2, 10, [500], [], none⟩]⟩, [100], [], [], [⟨101, false, false, ⟨101, 1, 10, [500], [], none⟩⟩], []⟩
private def exHostRB : SyncState := ⟨⟨[⟨1, []⟩, ⟨2, [99]⟩], [10, 11], [⟨100, 1, 10, [], [], none⟩, ⟨101, 1, 10, [], [100], none⟩, ⟨102, 2, 11, [], [], none⟩]⟩, [100], [1], [10], [⟨101, false, false, ⟨101, 3, 11, [], [], none⟩⟩], [⟨3, true, false, ⟨3, [99]⟩⟩]⟩
theorem counterexample_prefix_alias_rollback_dangling_jump : validGraphBool (preFixFinalize exAliasRB) = false ∧ validGraphBool (postFixFinalize exAliasRB) = true := ⟨by decide, by decide⟩
theorem counterexample_prefix_host_rollback_dangling_host_ident_jump : validGraphBool (preFixFinalize exHostRB) = false ∧ validGraphBool (postFixFinalize exHostRB) = true := ⟨by decide, by decide⟩
private theorem markRolled_le (k : Nat) : ∀ ops : List (PendingOp α), ((markRolled k ops).filter (!·.rolled)).length ≤ (ops.filter (!·.rolled)).length
  | [] => Nat.le_refl 0 | a :: as => by have ih := markRolled_le k as; unfold markRolled; cases hr : a.rolled <;> (try by_cases hk : (a.key == k) = true) <;> simp [*] <;> omega
private theorem markRolled_lt {k : Nat} : ∀ {ops : List (PendingOp α)}, (∃ op ∈ ops, op.key = k ∧ op.rolled = false) → ((markRolled k ops).filter (!·.rolled)).length < (ops.filter (!·.rolled)).length
  | [], ⟨_, h, _⟩ => nomatch h | a :: as, ⟨op, hm, hk, hr⟩ => by
    unfold markRolled; rcases List.mem_cons.mp hm with rfl | htail; · subst hk; simp [hr]; have := markRolled_le op.key as; omega
    · have ih := markRolled_lt ⟨op, htail, hk, hr⟩; cases ha : a.rolled <;> (try by_cases heq : (a.key == k) = true) <;> simp [*] <;> omega
private theorem scanAliasConflict_exists {f : α → List Nat} : ∀ {seen ops k}, scanAliasConflict f seen ops = some k → ∃ op ∈ ops, op.key = k ∧ op.rolled = false
  | _, [], _, h => by simp [scanAliasConflict] at h | seen, op :: rest, k, h => by
    simp only [scanAliasConflict] at h; cases hr : op.rolled
    · rw [hr] at h; simp only [Bool.false_eq_true, ↓reduceIte] at h; split at h; · cases h; exact ⟨op, List.mem_cons_self, rfl, hr⟩
      · rcases scanAliasConflict_exists h with ⟨o, hm, hk, hnr⟩; exact ⟨o, List.mem_cons_of_mem _ hm, hk, hnr⟩
    · rw [hr] at h; rcases scanAliasConflict_exists h with ⟨o, hm, hk, hnr⟩; exact ⟨o, List.mem_cons_of_mem _ hm, hk, hnr⟩
theorem convergeStep_decreases (st st' : SyncState) (h : convergeStep st = some st') : unrolledCount st' < unrolledCount st := by
  unfold convergeStep at h; cases h1 : findAliasRollback (·.id) nodeNames (survivingNodes st (specPruneNodes st)) st.nPend with
  | some k => rw [h1] at h; cases h; dsimp only [unrolledCount]; have := markRolled_lt (scanAliasConflict_exists h1); omega
  | none => rw [h1] at h; cases h2 : findAliasRollback (·.id) hostNames _ st.hPend with
    | some k => rw [h2] at h; cases h; dsimp only [unrolledCount]; have := markRolled_lt (scanAliasConflict_exists h2); omega
    | none => rw [h2] at h; rcases Option.map_eq_some_iff.mp h with ⟨k, h3, rfl⟩; rcases Option.map_eq_some_iff.mp h3 with ⟨op, hf, rfl⟩
              have hp := List.find?_some hf; simp only [Bool.and_eq_true, Bool.not_eq_true'] at hp; dsimp only [unrolledCount]; have := markRolled_lt ⟨op, List.mem_of_find?_eq_some hf, rfl, hp.1⟩; omega
theorem convergeLoop_terminates : ∀ fuel st, unrolledCount st < fuel → convergeStep (convergeLoop fuel st) = none
  | 0, _, h => by omega | k + 1, st, h => by simp only [convergeLoop]; cases hs : convergeStep st with | none => exact hs | some st' => exact convergeLoop_terminates k st' (by have := convergeStep_decreases st st' hs; omega)

structure ValidSyncInput (st : SyncState) : Prop where
  existingValid : ValidGraph st.existing
  liveNodesUniq : ∀ st', st'.existing = st.existing → (liveNodes st').Pairwise (fun a b => a.id ≠ b.id)
  updNodeKeyEq : ∀ op ∈ st.nPend, op.isAdd = false → op.next.id = op.key
  updHostKeyEq : ∀ op ∈ st.hPend, op.isAdd = false → op.next.id = op.key
  pendIdentValid : ∀ op ∈ st.nPend, op.next.identRef ∈ st.existing.idents
  pendParentLive : ∀ st', st'.existing = st.existing → ∀ op ∈ st'.nPend, op.rolled = false → ∀ p, op.next.parent = some p → ∃ t ∈ liveNodes st', t.id = p
private theorem markRolled_inv {P : PendingOp α → Prop} (hP : ∀ op, P op → P { op with rolled := true }) {k : Nat} : ∀ {ops}, (∀ o ∈ ops, P o) → ∀ o ∈ markRolled k ops, P o
  | [], _, _, h => nomatch h | a :: as, hall, o, h => by
    unfold markRolled at h; rcases List.mem_cons.mp h with rfl | ht
    · split <;> first | exact hP a (hall a List.mem_cons_self) | exact hall a List.mem_cons_self
    · exact markRolled_inv hP (fun x hx => hall x (List.mem_cons_of_mem _ hx)) o ht
private theorem convergeLoop_inv (P : SyncState → Prop) (hstep : ∀ s s', convergeStep s = some s' → P s → P s') : ∀ fuel s, P s → P (convergeLoop fuel s)
  | 0, _, hp => hp | k + 1, s, hp => by simp only [convergeLoop]; cases hs : convergeStep s with | none => exact hp | some s' => exact convergeLoop_inv P hstep k s' (hstep s s' hs hp)
private theorem existing_in_applyPending {idOf : α → Nat} {base : List α} {ops : List (PendingOp α)} (hupd : ∀ op ∈ ops, op.isAdd = false → idOf op.next = op.key) {x : α} (hx : x ∈ base) :
    ∃ y ∈ applyPending idOf base ops, idOf y = idOf x := by
  unfold applyPending; cases hf : ops.find? (fun op => !op.isAdd && op.key == idOf x && !op.rolled) with
  | none => exact ⟨x, List.mem_append_left _ (List.mem_map.mpr ⟨x, hx, by simp [hf]⟩), rfl⟩
  | some op => have hp := List.find?_some hf; simp only [Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq] at hp; exact ⟨op.next, List.mem_append_left _ (List.mem_map.mpr ⟨x, hx, by simp [hf]⟩), (hupd op (List.mem_of_find?_eq_some hf) hp.1.1).trans hp.1.2⟩

theorem import_sync_preserves_valid_graph (st : SyncState) (hval : ValidSyncInput st) :
    let sc := postFixConverged st; let g := postFixFinalize st
    findAliasRollback (·.id) nodeNames (survivingNodes sc (specPruneNodes sc)) sc.nPend = none ∧
    findAliasRollback (·.id) hostNames (survivingHosts sc (specPruneHosts sc (survivingNodes sc (specPruneNodes sc)))) sc.hPend = none ∧
    (∀ n ∈ g.nodes, ∃ h ∈ g.hosts, h.id = n.hostRef) ∧ (∀ n ∈ g.nodes, n.identRef ∈ g.idents) ∧
    (∀ n ∈ g.nodes, ∀ p, n.parent = some p → ∃ t ∈ g.nodes, t.id = p) ∧ (∀ n ∈ g.nodes, ∀ t ∈ liveNodes sc, (∃ hop ∈ n.jumpHops, hop ∈ nodeNames t) → t ∈ g.nodes) := by
  have hinv := convergeLoop_inv (fun s => s.existing = st.existing ∧ (∀ op ∈ s.nPend, (op.isAdd = false → op.next.id = op.key) ∧ op.next.identRef ∈ st.existing.idents) ∧ (∀ op ∈ s.hPend, op.isAdd = false → op.next.id = op.key)) (fun s s' hs ⟨he, hn, hh⟩ => by
    unfold convergeStep at hs; split at hs; · cases hs; exact ⟨he, markRolled_inv (fun _ h => h) hn, hh⟩
    · split at hs; · cases hs; exact ⟨he, hn, markRolled_inv (fun _ h => h) hh⟩
      · rcases Option.map_eq_some_iff.mp hs with ⟨_, _, rfl⟩; exact ⟨he, markRolled_inv (fun _ h => h) hn, hh⟩) (unrolledCount st + 1) st ⟨rfl, fun o ho => ⟨hval.updNodeKeyEq o ho, hval.pendIdentValid o ho⟩, hval.updHostKeyEq⟩
  have hfp := convergeLoop_terminates (unrolledCount st + 1) st (Nat.lt_succ_self _); dsimp only [postFixConverged, postFixFinalize] at hfp hinv ⊢
  generalize hsc : convergeLoop (unrolledCount st + 1) st = sc at hfp hinv ⊢
  have h1 : findAliasRollback (·.id) nodeNames (survivingNodes sc (specPruneNodes sc)) sc.nPend = none := by unfold convergeStep at hfp; cases h : findAliasRollback (·.id) nodeNames _ sc.nPend <;> simp_all
  have h2 : findAliasRollback (·.id) hostNames (survivingHosts sc (specPruneHosts sc (survivingNodes sc (specPruneNodes sc)))) sc.hPend = none := by unfold convergeStep at hfp; rw [h1] at hfp; cases h : findAliasRollback (·.id) hostNames _ sc.hPend <;> simp_all
  have h3 : findMissingHostRollback sc (survivingHosts sc (specPruneHosts sc (survivingNodes sc (specPruneNodes sc)))) = none := by unfold convergeStep at hfp; rw [h1, h2] at hfp; cases h : findMissingHostRollback sc _ <;> simp_all
  have hsafe := resolvePruneFixedPoint_safe (liveNodes sc) (fun n => sc.unmatchedN.contains n.id) (hval.liveNodesUniq sc hinv.1)
  have hNodeCase : ∀ n ∈ liveNodes sc, n ∈ sc.existing.nodes ∨ (∃ op ∈ sc.nPend, op.rolled = false ∧ op.next = n) := by
    intro n hn; unfold liveNodes applyPending at hn; rcases List.mem_append.mp hn with hb | ha
    · rcases List.mem_map.mp hb with ⟨e, he, hm⟩; cases hf : sc.nPend.find? (fun op => !op.isAdd && op.key == e.id && !op.rolled) with
      | none => rw [hf] at hm; subst hm; exact Or.inl he | some op => rw [hf] at hm; subst hm; have hp := List.find?_some hf; simp only [Bool.and_eq_true, Bool.not_eq_true'] at hp; exact Or.inr ⟨op, List.mem_of_find?_eq_some hf, hp.2, rfl⟩
    · rcases List.mem_map.mp ha with ⟨op, hop, rfl⟩; have hp := (List.mem_filter.mp hop).2; simp only [Bool.and_eq_true, Bool.not_eq_true'] at hp; exact Or.inr ⟨op, (List.mem_filter.mp hop).1, hp.2, rfl⟩
  have hNotPruned : ∀ n ∈ survivingNodes sc (specPruneNodes sc), ∀ t ∈ liveNodes sc, ((∃ hop ∈ n.jumpHops, hop ∈ nodeNames t) ∨ n.parent = some t.id) → t ∈ survivingNodes sc (specPruneNodes sc) := by
    intro n hn t ht href; refine List.mem_filter.mpr ⟨ht, ?_⟩; simp only [Bool.not_eq_true', List.contains_eq_mem, decide_eq_false_iff_not]; intro htp
    have hnr := hsafe.2 n (List.mem_filter.mp hn).1 (by simpa [survivingNodes, specPruneNodes] using (List.mem_filter.mp hn).2) t ht htp
    simp only [nodeRefsTarget, Bool.or_eq_false_iff, List.any_eq_false, beq_eq_false_iff_ne] at hnr; rcases href with ⟨hop, hhop, hmem⟩ | hpar
    · have hf := hnr.1 hop hhop; simp only [Bool.or_eq_true, beq_iff_eq, List.contains_eq_mem, decide_eq_true_eq] at hf; rcases List.mem_cons.mp hmem with rfl | hal; · exact hf (Or.inl rfl)
      · exact hf (Or.inr hal)
    · exact hnr.2 hpar
  refine ⟨h1, h2, ?_, ?_, ?_, fun n hn t ht href => hNotPruned n hn t ht (Or.inl href)⟩
  · intro n hn; rcases hNodeCase n (List.mem_filter.mp hn).1 with hex | ⟨op, hop, hnr, rfl⟩
    · rw [hinv.1] at hex; rcases hval.existingValid.2.2.1 n hex with ⟨h0, hh0, heq⟩; rw [← hinv.1] at hh0
      rcases existing_in_applyPending (idOf := (·.id)) hinv.2.2 hh0 with ⟨h, hh, hid⟩; refine ⟨h, List.mem_filter.mpr ⟨hh, ?_⟩, hid.trans heq⟩
      simp only [Bool.not_eq_true', List.contains_eq_mem, decide_eq_false_iff_not, specPruneHosts, List.mem_filter]; rintro ⟨_, hno⟩
      have hany : (survivingNodes sc (specPruneNodes sc)).any (fun n => n.hostRef == h.id) = true := List.any_eq_true.mpr ⟨n, hn, beq_iff_eq.mpr (hid.trans heq).symm⟩; rw [hany] at hno; cases hno
    · unfold findMissingHostRollback at h3; cases hf : sc.nPend.find? (fun o => !o.rolled && !(survivingHosts sc (specPruneHosts sc (survivingNodes sc (specPruneNodes sc)))).any (fun h => h.id == o.next.hostRef)) with
      | some _ => rw [hf] at h3; cases h3 | none => have hfalse := List.find?_eq_none.mp hf op hop; simp [hnr] at hfalse; exact hfalse
  · intro n hn; have hInE : n.identRef ∈ sc.existing.idents := by
      rcases hNodeCase n (List.mem_filter.mp hn).1 with hex | ⟨op, hop, _, rfl⟩
      · rw [hinv.1] at hex ⊢; exact hval.existingValid.2.2.2.1 n hex
      · rw [hinv.1]; exact (hinv.2.1 op hop).2
    exact List.mem_filter.mpr ⟨hInE, by simp only [Bool.or_eq_true, List.any_eq_true, beq_iff_eq]; exact Or.inr ⟨n, hn, rfl⟩⟩
  · intro n hn p hp; have hInLive : ∃ t ∈ liveNodes sc, t.id = p := by
      rcases hNodeCase n (List.mem_filter.mp hn).1 with hex | ⟨op, hop, hnr, rfl⟩
      · rw [hinv.1] at hex; rcases hval.existingValid.2.2.2.2.2 n hex p hp with ⟨t0, ht0, hid0⟩; rw [← hinv.1] at ht0
        rcases existing_in_applyPending (idOf := (·.id)) (fun o ho => (hinv.2.1 o ho).1) ht0 with ⟨t, ht, hid⟩; exact ⟨t, ht, hid.trans hid0⟩
      · exact hval.pendParentLive sc hinv.1 op hop hnr p hp
    rcases hInLive with ⟨t, htLive, hid⟩; exact ⟨t, hNotPruned n hn t htLive (Or.inr (by rw [hid]; exact hp)), hid⟩

/-! ## 3. `CheckGuardrailRenamePolicy` MCP Sandbox Monotonicity -/
inductive PolicyProfile where | directOperator | strictOperator | strictAgent | invalid deriving DecidableEq, Repr
def PolicyProfile.isValid : PolicyProfile → Bool | .invalid => false | _ => true
def PolicyProfile.enforcesGuardrailThresholds : PolicyProfile → Bool | .directOperator => false | _ => true
structure GuardInput where
  profile : PolicyProfile
  mcpSandbox : Bool
  baselineRank : Nat
  deriving DecidableEq, Repr
structure RenameEval where
  weakened : Bool
  oldDenied : Bool
  newDenied : Bool
  strictDrift : Bool
  indirectSync : Bool
  pairReqRank : Nat
  deriving DecidableEq, Repr
inductive RenameVerdict where | allow | scopeEscalated | authDenied deriving DecidableEq, Repr
def classifyRename (strictAgent enforcesApproval : Bool) (baselineRank : Nat) (e : RenameEval) : RenameVerdict :=
  if e.newDenied || (e.oldDenied && (strictAgent || e.weakened || e.indirectSync)) then .authDenied
  else if (enforcesApproval && decide (e.pairReqRank > baselineRank)) || (e.weakened && (strictAgent || e.strictDrift)) then .scopeEscalated else .allow
def preFixCheckRename (g : GuardInput) (e : RenameEval) : RenameVerdict := classifyRename (g.profile == .strictAgent || !g.profile.isValid) (g.profile.enforcesGuardrailThresholds || !g.profile.isValid) g.baselineRank e
def postFixCheckRename (g : GuardInput) (e : RenameEval) : RenameVerdict := let s := g.mcpSandbox || g.profile == .strictAgent || !g.profile.isValid; classifyRename s (s || g.profile.enforcesGuardrailThresholds) g.baselineRank e

theorem counterexample_prefix_mcp_weakening_bypass : preFixCheckRename ⟨.directOperator, true, 1⟩ ⟨true, false, false, false, false, 1⟩ = .allow ∧ postFixCheckRename ⟨.directOperator, true, 1⟩ ⟨true, false, false, false, false, 1⟩ = .scopeEscalated := ⟨by decide, by decide⟩
theorem counterexample_prefix_mcp_escalation_bypass : preFixCheckRename ⟨.directOperator, true, 1⟩ ⟨false, false, false, false, false, 2⟩ = .allow ∧ postFixCheckRename ⟨.directOperator, true, 1⟩ ⟨false, false, false, false, false, 2⟩ = .scopeEscalated := ⟨by decide, by decide⟩
theorem postFix_mcp_forbids_weakening (g : GuardInput) (e : RenameEval) (hmcp : g.mcpSandbox = true) (hw : e.weakened = true) : postFixCheckRename g e ≠ .allow := by unfold postFixCheckRename classifyRename; simp [hmcp, hw]; split <;> simp
theorem postFix_mcp_forbids_denied (g : GuardInput) (e : RenameEval) (hmcp : g.mcpSandbox = true) (hd : e.oldDenied = true ∨ e.newDenied = true) : postFixCheckRename g e = .authDenied := by unfold postFixCheckRename classifyRename; rcases hd with h | h <;> simp [hmcp, h]
theorem postFix_mcp_enforces_baseline_rank (g : GuardInput) (e : RenameEval) (hmcp : g.mcpSandbox = true) (hr : e.pairReqRank > g.baselineRank) : postFixCheckRename g e ≠ .allow := by unfold postFixCheckRename classifyRename; simp [hmcp, hr]; split <;> simp
theorem postFix_mcp_subsumes_strict_agent (g : GuardInput) (e : RenameEval) (hmcp : g.mcpSandbox = true) : postFixCheckRename g e = postFixCheckRename { g with profile := .strictAgent } e := by unfold postFixCheckRename; simp [hmcp]

/-! ## 4. `FormatBoundedDerivedID` / `AllocateBoundedDerivedID` Length, UTF-8 & Termination -/
def maxIDLen : Nat := 128
def hexTagLen : Nat := 16
def dashByte : UInt8 := 0x2D
def isRuneStart (b : UInt8) : Bool := (b &&& 0xC0) != 0x80
def isContByte (b : UInt8) : Bool := (b &&& 0xC0) == 0x80
def isTrimByte (b : UInt8) : Bool := b == 0x2E || b == 0x2D || b == 0x5F
abbrev HashTagFn := List UInt8 → List UInt8
inductive ValidUTF8 : List UInt8 → Prop where
  | nil : ValidUTF8 []
  | rune {a : UInt8} {cs rest : List UInt8} : isRuneStart a = true → (∀ b ∈ cs, isContByte b = true) → cs.length ≤ 3 → ValidUTF8 rest → ValidUTF8 ((a :: cs) ++ rest)
theorem validUTF8_append {xs ys : List UInt8} (hx : ValidUTF8 xs) (hy : ValidUTF8 ys) : ValidUTF8 (xs ++ ys) := by induction hx with | nil => exact hy | rune ha hcs hl _ ih => rw [List.append_assoc]; exact .rune ha hcs hl ih
def truncateUTF8Idx (bs : List UInt8) : Nat → Nat | 0 => 0 | k + 1 => match bs[k + 1]? with | some b => if isRuneStart b then k + 1 else truncateUTF8Idx bs k | none => k + 1
def trimRightSep (bs : List UInt8) : List UInt8 := (bs.reverse.dropWhile isTrimByte).reverse
def preFixFormat (h : HashTagFn) (pfx body : List UInt8) : List UInt8 :=
  let cand := pfx ++ body; if cand.length ≤ maxIDLen then cand
  else let hexTag := h cand; let tag := dashByte :: hexTag
    if maxIDLen ≤ pfx.length + tag.length then (pfx ++ hexTag).take maxIDLen
    else let trunc := trimRightSep (body.take (truncateUTF8Idx body (min (maxIDLen - pfx.length - tag.length) body.length))); if trunc.isEmpty then pfx ++ hexTag else pfx ++ trunc ++ tag
def postFixFormat (h : HashTagFn) (pfx body : List UInt8) : List UInt8 :=
  let cand := pfx ++ body; if cand.length ≤ maxIDLen then cand
  else let hexTag := h cand; let tag := dashByte :: hexTag
    if maxIDLen ≤ pfx.length + tag.length then let pTrunc := trimRightSep (pfx.take (truncateUTF8Idx pfx (min pfx.length (maxIDLen - tag.length)))); if pTrunc.isEmpty then hexTag else pTrunc ++ tag
    else let trunc := trimRightSep (body.take (truncateUTF8Idx body (min (maxIDLen - pfx.length - tag.length) body.length))); if trunc.isEmpty then pfx ++ hexTag else pfx ++ trunc ++ tag
private def sampleHash (xs : List UInt8) : List UInt8 := List.replicate hexTagLen (0x61 + UInt8.ofNat (xs.length % 6))
theorem counterexample_prefix_derived_id_loop_at_128 : let pfx := List.replicate 128 (0x61 : UInt8)
    preFixFormat sampleHash pfx [0x31] = pfx ∧ preFixFormat sampleHash pfx [0x32] = pfx ∧ postFixFormat sampleHash pfx [0x31] ≠ postFixFormat sampleHash pfx [0x31, 0x32] := by
  refine ⟨by simp [preFixFormat, maxIDLen, hexTagLen, sampleHash], by simp [preFixFormat, maxIDLen, hexTagLen, sampleHash], fun heq => ?_⟩
  have hlast := congrArg (·.getLast?) heq
  have hl1 : (postFixFormat sampleHash (List.replicate 128 0x61) [0x31]).getLast? = some 0x64 := by simp [postFixFormat, maxIDLen, hexTagLen, sampleHash, truncateUTF8Idx, trimRightSep, isRuneStart, isTrimByte]
  have hl2 : (postFixFormat sampleHash (List.replicate 128 0x61) [0x31, 0x32]).getLast? = some 0x65 := by simp [postFixFormat, maxIDLen, hexTagLen, sampleHash, truncateUTF8Idx, trimRightSep, isRuneStart, isTrimByte]
  rw [hl1, hl2] at hlast; cases hlast
theorem counterexample_prefix_derived_id_utf8_corrupt : let pfx := List.replicate 126 (0x61 : UInt8) ++ [0xE4, 0xB8, 0xAD]
    (preFixFormat sampleHash pfx [0x78]).getLast? = some 0xB8 ∧ isContByte 0xB8 = true := ⟨by simp [preFixFormat, maxIDLen, hexTagLen, sampleHash], by decide⟩

private theorem truncateUTF8Idx_le (bs : List UInt8) : ∀ k, truncateUTF8Idx bs k ≤ k
  | 0 => Nat.le_refl 0 | k + 1 => by unfold truncateUTF8Idx; cases bs[k + 1]? with | none => exact Nat.le_refl _ | some b => cases hrs : isRuneStart b <;> simp [hrs] <;> have := truncateUTF8Idx_le bs k <;> omega
private theorem length_dropWhile_le (p : α → Bool) : ∀ ys : List α, (ys.dropWhile p).length ≤ ys.length
  | [] => Nat.le_refl 0 | a :: as => by simp only [List.dropWhile_cons]; cases p a <;> simp <;> have := length_dropWhile_le p as <;> omega
private theorem length_trimRightSep_le (bs : List UInt8) : (trimRightSep bs).length ≤ bs.length := by unfold trimRightSep; simpa [List.length_reverse] using length_dropWhile_le isTrimByte bs.reverse
theorem postFixFormat_len_le_max (h : HashTagFn) (hh : ∀ xs, (h xs).length = hexTagLen) (pfx body : List UInt8) : (postFixFormat h pfx body).length ≤ maxIDLen := by
  unfold postFixFormat; dsimp only; split; · assumption
  · have htag : (dashByte :: h (pfx ++ body)).length = 17 := by simp [hh, hexTagLen]
    split
    · have hpk := truncateUTF8Idx_le pfx (min pfx.length (maxIDLen - (dashByte :: h (pfx ++ body)).length)); have htr := length_trimRightSep_le (pfx.take (truncateUTF8Idx pfx (min pfx.length (maxIDLen - (dashByte :: h (pfx ++ body)).length))))
      split <;> first | (rw [hh]; decide) | (rw [List.length_append]; rw [List.length_take] at htr; rw [htag] at *; unfold maxIDLen at *; omega)
    · rename_i hlt; have hbk := truncateUTF8Idx_le body (min (maxIDLen - pfx.length - (dashByte :: h (pfx ++ body)).length) body.length); have htr := length_trimRightSep_le (body.take (truncateUTF8Idx body (min (maxIDLen - pfx.length - (dashByte :: h (pfx ++ body)).length) body.length)))
      split <;> first | (simp only [List.length_append, hh]; rw [htag] at hlt; unfold hexTagLen maxIDLen at *; omega) | (rw [List.length_append, List.length_append]; rw [List.length_take] at htr; rw [htag] at *; unfold maxIDLen at *; omega)
private theorem validUTF8_take_boundary {bs : List UInt8} (hv : ValidUTF8 bs) : ∀ k, (bs[k]?.map isRuneStart).getD true = true → ValidUTF8 (bs.take k) := by
  induction hv with
  | nil => intro k _; simp; exact .nil
  | @rune a cs rest ha hcs hl _ ih =>
    intro k hk; by_cases h0 : k = 0; · subst h0; exact .nil
    · by_cases hlt : k < (a :: cs).length
      · exfalso; rw [List.getElem?_append_left hlt] at hk; cases k with | zero => exact h0 rfl | succ j =>
          have hj : j < cs.length := by simp at hlt; omega
          have hcb := hcs cs[j] (List.getElem_mem hj); simp only [List.getElem?_cons_succ, List.getElem?_eq_getElem hj, Option.map_some, Option.getD_some] at hk; simp [isRuneStart, isContByte] at hk hcb; exact hk hcb
      · have hge : (a :: cs).length ≤ k := by omega
        rw [List.take_append, List.take_of_length_le hge]; rw [List.getElem?_append_right hge] at hk; exact .rune ha hcs hl (ih _ hk)
private theorem validUTF8_truncate (bs : List UInt8) (hv : ValidUTF8 bs) (k : Nat) : ValidUTF8 (bs.take (truncateUTF8Idx bs k)) := by
  by_cases h0 : truncateUTF8Idx bs k = 0; · rw [h0]; exact .nil
  · exact validUTF8_take_boundary hv _ (by induction k with | zero => simp [truncateUTF8Idx] at h0 | succ k ih =>
      unfold truncateUTF8Idx at h0 ⊢; cases hb : bs[k + 1]? with | none => simp [hb] | some b => cases hrs : isRuneStart b with | true => simp [hb, hrs] | false => rw [hb] at h0; simp only [hrs, Bool.false_eq_true, ↓reduceIte] at h0 ⊢; exact ih h0)
private theorem dropWhile_split (p : α → Bool) : ∀ ys : List α, ys.dropWhile p = ys ∨ ∃ a pref, ys = pref ++ a :: ys.dropWhile p ∧ p a = true
  | [] => Or.inl rfl | a :: as => by simp only [List.dropWhile_cons]; cases ha : p a; · exact Or.inl rfl
                                     · simp only [↓reduceIte]; rcases dropWhile_split p as with h1 | ⟨a', pref, hp, ha'⟩
                                       · exact Or.inr ⟨a, [], by rw [h1]; rfl, ha⟩
                                       · exact Or.inr ⟨a', a :: pref, by rw [List.cons_append, ← hp], ha'⟩
private theorem validUTF8_trimRightSep (bs : List UInt8) (hv : ValidUTF8 bs) : ValidUTF8 (trimRightSep bs) := by
  rcases dropWhile_split isTrimByte bs.reverse with h1 | ⟨a, pref, hp, ha⟩; · simpa [trimRightSep, h1] using hv
  · have hbs : bs = trimRightSep bs ++ a :: pref.reverse := by have := congrArg List.reverse hp; simpa [trimRightSep, List.reverse_append] using this
    generalize ht : trimRightSep bs = t at hbs ⊢; rw [show t = bs.take t.length by rw [hbs, List.take_left]]; apply validUTF8_take_boundary hv
    rw [show bs[t.length]? = some a by rw [hbs, List.getElem?_append_right (Nat.le_refl _)]; simp]; simp only [Option.map_some, Option.getD_some]; unfold isTrimByte at ha; simp only [Bool.or_eq_true, beq_iff_eq] at ha; rcases ha with (rfl | rfl) | rfl <;> decide
theorem postFixFormat_preserves_utf8 (h : HashTagFn) (hUTF8 : ∀ xs, ValidUTF8 (h xs)) (pfx body : List UInt8) (hp : ValidUTF8 pfx) (hb : ValidUTF8 body) : ValidUTF8 (postFixFormat h pfx body) := by
  have hdash : ValidUTF8 [dashByte] := .rune (cs := []) (by decide) (by simp) (by decide) .nil; unfold postFixFormat; dsimp only; split; · exact validUTF8_append hp hb
  · have htag := validUTF8_append hdash (hUTF8 (pfx ++ body))
    split <;> split <;> first | exact hUTF8 _ | exact validUTF8_append hp (hUTF8 _) | exact validUTF8_append (validUTF8_trimRightSep _ (validUTF8_truncate pfx hp _)) htag | exact validUTF8_append (validUTF8_append hp (validUTF8_trimRightSep _ (validUTF8_truncate body hb _))) htag

def encodeSuffix (n : Nat) : List UInt8 := dashByte :: (toString n).toUTF8.toList
abbrev derivedCand (h : HashTagFn) (pfx body : List UInt8) (k : Nat) : List UInt8 := postFixFormat h pfx (body ++ encodeSuffix k)
def findUnused (f : Nat → List UInt8) (used : List (List UInt8)) : Nat → Nat → Option (List UInt8) | _, 0 => none | k, fuel + 1 => if used.contains (f k) then findUnused f used (k + 1) fuel else some (f k)
private def countHits (f : Nat → List UInt8) (x : List UInt8) : Nat → Nat | 0 => 0 | k + 1 => countHits f x k + if f k == x then 1 else 0
private theorem countHits_ge1 {f : Nat → List UInt8} {x : List UInt8} : ∀ {k}, 1 ≤ countHits f x k → ∃ i < k, f i = x
  | 0, h => by simp [countHits] at h | k + 1, h => by simp only [countHits] at h; cases heq : (f k == x); · simp [heq] at h; rcases countHits_ge1 h with ⟨i, hi, hf⟩; exact ⟨i, by omega, hf⟩
                                                      · exact ⟨k, Nat.lt_succ_self k, beq_iff_eq.mp heq⟩
private theorem countHits_le1_of_eq {f : Nat → List UInt8} (h2 : ∀ a b c, f a = f b → f b = f c → a = b ∨ b = c ∨ a = c) {k : Nat} : countHits f (f k) k ≤ 1 := by
  have hge2 : ∀ m, 2 ≤ countHits f (f k) m → ∃ i j, i < j ∧ j < m ∧ f i = f k ∧ f j = f k := by
    intro m; induction m with | zero => intro h; simp [countHits] at h | succ m ih =>
      intro h; simp only [countHits] at h; cases heq : (f m == f k)
      · simp [heq] at h; rcases ih h with ⟨i, j, h1, h2', f1, f2⟩; exact ⟨i, j, h1, by omega, f1, f2⟩
      · simp [heq] at h; rcases countHits_ge1 (by omega) with ⟨i, hi, fi⟩; exact ⟨i, m, hi, Nat.lt_succ_self m, fi, beq_iff_eq.mp heq⟩
  by_cases hgt : 2 ≤ countHits f (f k) k; · rcases hge2 k hgt with ⟨i, j, h1, h2', fi, fj⟩; rcases h2 i j k (fi.trans fj.symm) fj with rfl | rfl | rfl <;> omega
  · omega
private theorem postFixFormat_long_suffix (h : HashTagFn) (pfx b : List UInt8) (hgt : ¬ (pfx ++ b).length ≤ maxIDLen) : ∃ pre, postFixFormat h pfx b = pre ++ h (pfx ++ b) := by
  unfold postFixFormat; dsimp only; split; · rename_i hc; exact absurd hc hgt
  · split <;> split <;> first | exact ⟨[], rfl⟩ | exact ⟨pfx, rfl⟩ | exact ⟨_, (List.append_assoc _ [dashByte] _).symm⟩
theorem postFixFormat_two_to_one (h : HashTagFn) (hh : ∀ xs, (h xs).length = hexTagLen) (hinjH : ∀ a b, h a = h b → a = b) (pfx body : List UInt8)
    (hEncInj : ∀ i j, encodeSuffix i = encodeSuffix j → i = j) : ∀ a b c, derivedCand h pfx body a = derivedCand h pfx body b → derivedCand h pfx body b = derivedCand h pfx body c → a = b ∨ b = c ∨ a = c := by
  intro a b c hab hbc
  have hSame : ∀ x y, derivedCand h pfx body x = derivedCand h pfx body y → (((pfx ++ (body ++ encodeSuffix x)).length ≤ maxIDLen ∧ (pfx ++ (body ++ encodeSuffix y)).length ≤ maxIDLen) ∨ (¬ (pfx ++ (body ++ encodeSuffix x)).length ≤ maxIDLen ∧ ¬ (pfx ++ (body ++ encodeSuffix y)).length ≤ maxIDLen)) → x = y := by
    intro x y hxy hbr; rcases hbr with ⟨sx, sy⟩ | ⟨lx, ly⟩
    · simp only [derivedCand, postFixFormat, sx, sy, ↓reduceIte] at hxy; exact hEncInj x y (List.append_cancel_left (List.append_cancel_left hxy))
    · rcases postFixFormat_long_suffix h pfx _ lx with ⟨px, hpx⟩; rcases postFixFormat_long_suffix h pfx _ ly with ⟨py, hpy⟩
      exact hEncInj x y (List.append_cancel_left (List.append_cancel_left (hinjH _ _ (List.append_inj_right' (by rw [← hpx, ← hpy]; exact hxy) (by rw [hh, hh])))))
  by_cases ha : (pfx ++ (body ++ encodeSuffix a)).length ≤ maxIDLen <;> by_cases hb : (pfx ++ (body ++ encodeSuffix b)).length ≤ maxIDLen <;> by_cases hc : (pfx ++ (body ++ encodeSuffix c)).length ≤ maxIDLen <;>
  first | exact Or.inl (hSame a b hab (Or.inl ⟨ha, hb⟩)) | exact Or.inl (hSame a b hab (Or.inr ⟨ha, hb⟩)) | exact Or.inr (Or.inl (hSame b c hbc (Or.inl ⟨hb, hc⟩)))
        | exact Or.inr (Or.inl (hSame b c hbc (Or.inr ⟨hb, hc⟩))) | exact Or.inr (Or.inr (hSame a c (hab.trans hbc) (Or.inl ⟨ha, hc⟩))) | exact Or.inr (Or.inr (hSame a c (hab.trans hbc) (Or.inr ⟨ha, hc⟩)))
theorem postFixAllocate_terminates (h : HashTagFn) (hh : ∀ xs, (h xs).length = hexTagLen) (hinjH : ∀ a b, h a = h b → a = b) (hUTF8 : ∀ xs, ValidUTF8 (h xs))
    (hEncInj : ∀ i j, encodeSuffix i = encodeSuffix j → i = j) (hEncUTF8 : ∀ k, ValidUTF8 (encodeSuffix k)) (pfx body : List UInt8) (hp : ValidUTF8 pfx) (hb : ValidUTF8 body) (used : List (List UInt8)) :
    ∃ out, findUnused (derivedCand h pfx body) used 2 (2 * used.length + 1) = some out ∧ out ∉ used ∧ out.length ≤ maxIDLen ∧ ValidUTF8 out := by
  have h2 := postFixFormat_two_to_one h hh hinjH pfx body hEncInj
  have hpool : ∀ m (pool : List (List UInt8)) k, pool.length ≤ m → (∀ x ∈ used, 2 ≤ countHits (derivedCand h pfx body) x k + pool.count x) →
      ∃ out, findUnused (derivedCand h pfx body) used k (m + 1) = some out ∧ out ∉ used ∧ ∃ j, out = derivedCand h pfx body j := by
    intro m; induction m with
    | zero => intro pool k hlen hcov; cases hm : used.contains (derivedCand h pfx body k) with
      | false => exact ⟨_, by rw [findUnused, hm]; rfl, by simpa [List.contains_eq_mem] using hm, k, rfl⟩
      | true => have hpe : pool = [] := List.eq_nil_of_length_eq_zero (by omega); have h1 := hcov _ (by simpa [List.contains_eq_mem] using hm); have hle := countHits_le1_of_eq h2 (k := k); rw [hpe] at h1; simp at h1; omega
    | succ m ih => intro pool k hlen hcov; cases hm : used.contains (derivedCand h pfx body k) with
      | false => exact ⟨_, by rw [findUnused, hm]; rfl, by simpa [List.contains_eq_mem] using hm, k, rfl⟩
      | true =>
        have h1 := hcov _ (by simpa [List.contains_eq_mem] using hm); have hle := countHits_le1_of_eq h2 (k := k); have hmemP : derivedCand h pfx body k ∈ pool := List.count_pos_iff.mp (by omega)
        rcases ih (pool.erase _) (k + 1) (by rw [List.length_erase_of_mem hmemP]; omega) (fun x hx => by
          have hc := hcov x hx; simp only [countHits, List.count_erase]
          by_cases hfx : derivedCand h pfx body k = x <;> first | (subst hfx; simp; omega) | (simp [beq_false_of_ne hfx]; exact hc)) with ⟨out, hres, hnot, j, rfl⟩
        exact ⟨_, by rw [findUnused, hm]; exact hres, hnot, j, rfl⟩
  rcases hpool (2 * used.length) (used ++ used) 2 (by simp; omega) (fun x hx => by rw [List.count_append]; have := List.count_pos_iff.mpr hx; omega) with ⟨out, hres, hnot, j, rfl⟩
  exact ⟨_, hres, hnot, postFixFormat_len_le_max h hh _ _, postFixFormat_preserves_utf8 h hUTF8 _ _ hp (validUTF8_append hb (hEncUTF8 j))⟩

end XOps.InventoryGraph

#print axioms XOps.InventoryGraph.pruneStep_mono
#print axioms XOps.InventoryGraph.resolvePruneFixedPoint_safe
#print axioms XOps.InventoryGraph.resolvePruneFixedPoint_greatest
#print axioms XOps.InventoryGraph.counterexample_prefix_alias_rollback_dangling_jump
#print axioms XOps.InventoryGraph.counterexample_prefix_host_rollback_dangling_host_ident_jump
#print axioms XOps.InventoryGraph.convergeLoop_terminates
#print axioms XOps.InventoryGraph.import_sync_preserves_valid_graph
#print axioms XOps.InventoryGraph.counterexample_prefix_mcp_weakening_bypass
#print axioms XOps.InventoryGraph.counterexample_prefix_mcp_escalation_bypass
#print axioms XOps.InventoryGraph.postFix_mcp_forbids_weakening
#print axioms XOps.InventoryGraph.postFix_mcp_enforces_baseline_rank
#print axioms XOps.InventoryGraph.counterexample_prefix_derived_id_loop_at_128
#print axioms XOps.InventoryGraph.counterexample_prefix_derived_id_utf8_corrupt
#print axioms XOps.InventoryGraph.postFixFormat_len_le_max
#print axioms XOps.InventoryGraph.postFixFormat_preserves_utf8
#print axioms XOps.InventoryGraph.postFixAllocate_terminates
