/-!
  specs/lean/RuntimeKernel.lean — Standalone Lean 4 formal falsification & soundness spec (Slice 3F).
  Covers: (1) multi-hop pool forest & leaves-first eviction, (2) signed `Int32` ringQueue arithmetic,
  FIFO refinement & `popAll` tail clearing, (3) `autotmpl` fuel-bounded evaluator & JS escaping.
  Verify with: `lean specs/lean/RuntimeKernel.lean`
-/
namespace XOps.RuntimeKernel

/-! ### 1. Multi-Hop Connection Pool Forest & Leaves-First Eviction -/
structure HopNode where
  id : Nat
  hopIndex : Nat
  epoch : Nat
  parent : Option Nat
  deriving DecidableEq, Repr
structure PoolForest where
  nodes : Nat → Option HopNode
  nextEpoch : Nat
def WellFormedForest (f : PoolForest) : Prop :=
  ∀ id n, f.nodes id = some n → n.id = id ∧ n.epoch ≤ f.nextEpoch ∧
    match n.parent with
    | none => n.hopIndex = 0
    | some pid => ∃ p, f.nodes pid = some p ∧ n.hopIndex = p.hopIndex + 1 ∧ p.epoch < n.epoch
inductive IsAncestor (f : PoolForest) : Nat → Nat → Prop where
  | direct {pid cid p c} : f.nodes cid = some c → c.parent = some pid → f.nodes pid = some p → IsAncestor f pid cid
  | step {anc pid cid p c} : f.nodes cid = some c → c.parent = some pid → f.nodes pid = some p → IsAncestor f anc pid → IsAncestor f anc cid
private theorem isAncestor_hopIndex_lt {f : PoolForest} (hwf : WellFormedForest f) {anc desc : Nat} (h : IsAncestor f anc desc) :
    ∃ a d, f.nodes anc = some a ∧ f.nodes desc = some d ∧ a.hopIndex < d.hopIndex := by
  induction h with
  | direct hc hpar hp => have ⟨_, _, hr⟩ := hwf _ _ hc; rw [hpar] at hr; rcases hr with ⟨_, hp', _, _⟩; rw [hp] at hp'; cases hp'; exact ⟨_, _, hp, hc, by omega⟩
  | step hc hpar hp _ ih => rcases ih with ⟨a, _, ha, hp', _⟩; have ⟨_, _, hr⟩ := hwf _ _ hc; rw [hpar] at hr
                            rcases hr with ⟨_, hp'', _, _⟩; rw [hp] at hp'' hp'; cases hp''; cases hp'; exact ⟨a, _, ha, hc, by omega⟩
def publishHop (f : PoolForest) (id : Nat) (parent : Option Nat) : PoolForest :=
  let ep := f.nextEpoch + 1
  let hIdx := match parent with | none => 0 | some pid => match f.nodes pid with | some p => p.hopIndex + 1 | none => 0
  { nodes := fun k => if k = id then some { id, hopIndex := hIdx, epoch := ep, parent } else f.nodes k, nextEpoch := ep }
theorem forest_acyclic_and_epoch_monotone (f : PoolForest) (hwf : WellFormedForest f) :
    (∀ id, ¬ IsAncestor f id id) ∧
    (∀ id parent, f.nodes id = none → (match parent with | none => True | some pid => ∃ p, f.nodes pid = some p) →
      WellFormedForest (publishHop f id parent) ∧ f.nextEpoch < (publishHop f id parent).nextEpoch) := by
  refine ⟨fun id hc => by rcases isAncestor_hopIndex_lt hwf hc with ⟨_, _, ha, hd, _⟩; rw [ha] at hd; cases hd; omega, fun id parent hfr hpar => ⟨?_, by simp [publishHop]⟩⟩
  intro k n hkn; simp only [publishHop] at hkn ⊢; by_cases hk : k = id
  · subst hk; simp only [↓reduceIte, Option.some.injEq] at hkn; subst hkn; dsimp only; refine ⟨rfl, Nat.le_refl _, ?_⟩
    cases parent with | none => rfl | some pid =>
      rcases hpar with ⟨p, hp⟩; have hne : pid ≠ k := fun e => by subst e; rw [hfr] at hp; cases hp
      have ⟨_, hple, _⟩ := hwf pid p hp; exact ⟨p, by simp only [hne, ↓reduceIte, hp], by simp only [hp], by omega⟩
  · simp only [hk, ↓reduceIte] at hkn; have ⟨hkid, hkep, hr⟩ := hwf k n hkn; refine ⟨hkid, by omega, ?_⟩
    cases hnp : n.parent with | none => rw [hnp] at hr; exact hr | some pid =>
      rw [hnp] at hr; rcases hr with ⟨p, hp, hidx, heplt⟩; have hne : pid ≠ id := fun e => by subst e; rw [hfr] at hp; cases hp
      exact ⟨p, by simp only [hne, ↓reduceIte, hp], hidx, heplt⟩
def IsReverseToposort (f : PoolForest) (ord : List HopNode) : Prop :=
  ∀ i j (hi : i < ord.length) (hj : j < ord.length), i < j → ¬ IsAncestor f (ord[i]).id (ord[j]).id
def leavesFirstLE (a b : HopNode) : Bool := b.hopIndex < a.hopIndex || (a.hopIndex == b.hopIndex && a.id ≤ b.id)
def insertLeafFirst (x : HopNode) : List HopNode → List HopNode
  | [] => [x] | y :: ys => if leavesFirstLE x y then x :: y :: ys else y :: insertLeafFirst x ys
def sortLeavesFirst : List HopNode → List HopNode | [] => [] | x :: xs => insertLeafFirst x (sortLeavesFirst xs)
def HopIndexDesc : List HopNode → Prop | [] => True | x :: xs => (∀ y ∈ xs, y.hopIndex ≤ x.hopIndex) ∧ HopIndexDesc xs
private theorem mem_insertLeafFirst {x y : HopNode} {xs : List HopNode} : y ∈ insertLeafFirst x xs ↔ y = x ∨ y ∈ xs := by
  induction xs with | nil => simp [insertLeafFirst] | cons z zs ih =>
    simp only [insertLeafFirst]; split; · simp [List.mem_cons]
    · simp only [List.mem_cons, ih]; exact ⟨fun h => by rcases h with rfl | rfl | h <;> simp [*], fun h => by rcases h with rfl | rfl | h <;> simp [*]⟩
private theorem sortLeavesFirst_desc (xs : List HopNode) : HopIndexDesc (sortLeavesFirst xs) := by
  have hins : ∀ x ys, HopIndexDesc ys → HopIndexDesc (insertLeafFirst x ys) := fun x ys => by
    induction ys with | nil => intro _; exact ⟨fun _ hm => (by cases hm), trivial⟩ | cons z zs ih =>
      rintro ⟨hz, hzs⟩; simp only [insertLeafFirst]; split
      · rename_i hle; have hge : z.hopIndex ≤ x.hopIndex := by simp only [leavesFirstLE, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hle; omega
        exact ⟨fun y hy => (List.mem_cons.mp hy).elim (fun e => e ▸ hge) (fun h => Nat.le_trans (hz y h) hge), hz, hzs⟩
      · rename_i hnot; have hgt : x.hopIndex ≤ z.hopIndex := by simp only [leavesFirstLE, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq, not_or, not_and] at hnot; omega
        exact ⟨fun y hy => (mem_insertLeafFirst.mp hy).elim (fun e => e ▸ hgt) (hz y), ih hzs⟩
  induction xs with | nil => trivial | cons x xs ih => exact hins x _ ih
theorem sortLeavesFirst_reverse_toposort (f : PoolForest) (hwf : WellFormedForest f) (xs : List HopNode)
    (hin : ∀ n ∈ xs, f.nodes n.id = some n) : IsReverseToposort f (sortLeavesFirst xs) := by
  have hmem : ∀ {y : HopNode} {ys : List HopNode}, y ∈ sortLeavesFirst ys ↔ y ∈ ys := fun {y ys} => by
    induction ys with | nil => simp [sortLeavesFirst] | cons z zs ih => simp [sortLeavesFirst, mem_insertLeafFirst, ih]
  have hget : ∀ {ys : List HopNode}, HopIndexDesc ys → ∀ i j (hi : i < ys.length) (hj : j < ys.length), i < j → (ys[j]).hopIndex ≤ (ys[i]).hopIndex := by
    intro ys; induction ys with | nil => intro _ _ _ hi; cases hi | cons x rest ih =>
      rintro ⟨hx, hrest⟩ i j hi hj hij; cases i with
      | zero => cases j with | zero => omega | succ j' => exact hx (rest[j']'(by simpa using hj)) (List.getElem_mem _)
      | succ i' => cases j with | zero => omega | succ j' => exact ih hrest i' j' (by simpa using hi) (by simpa using hj) (by omega)
  intro i j hi hj hij hanc; have hge := hget (sortLeavesFirst_desc xs) i j hi hj hij
  rcases isAncestor_hopIndex_lt hwf hanc with ⟨_, _, ha, hd, _⟩
  rw [hin _ (hmem.mp (List.getElem_mem hi))] at ha; cases ha; rw [hin _ (hmem.mp (List.getElem_mem hj))] at hd; cases hd; omega
inductive Interleave {α : Type} : List α → List α → List α → Prop where
  | nil_left {bs} : Interleave [] bs bs | nil_right {as} : Interleave as [] as
  | left {a as bs cs} : Interleave as bs cs → Interleave (a :: as) bs (a :: cs) | right {a as bs cs} : Interleave as bs cs → Interleave as (a :: bs) (a :: cs)
inductive AdmissibleCloseOrder {α : Type} : List (List α) → List α → Prop where
  | nil : AdmissibleCloseOrder [] [] | cons {b bs rest out} : AdmissibleCloseOrder bs rest → Interleave b rest out → AdmissibleCloseOrder (b :: bs) out
def chain3Forest : PoolForest := { nodes := fun | 0 => some ⟨0, 0, 1, none⟩ | 1 => some ⟨1, 1, 2, some 0⟩ | 2 => some ⟨2, 2, 3, some 1⟩ | _ => none, nextEpoch := 3 }
def preFixOnEvictIdleBatches : List (List HopNode) := [[⟨2, 2, 3, some 1⟩], [⟨1, 1, 2, some 0⟩], [⟨0, 0, 1, none⟩]]
theorem preFix_onEvictIdle_concurrent_race :
    ∃ ord, AdmissibleCloseOrder preFixOnEvictIdleBatches ord ∧ ¬ IsReverseToposort chain3Forest ord :=
  ⟨[⟨0, 0, 1, none⟩, ⟨1, 1, 2, some 0⟩, ⟨2, 2, 3, some 1⟩],
   AdmissibleCloseOrder.cons (AdmissibleCloseOrder.cons (AdmissibleCloseOrder.cons AdmissibleCloseOrder.nil Interleave.nil_right)
     (Interleave.right (Interleave.left Interleave.nil_left))) (Interleave.right (Interleave.right (Interleave.left Interleave.nil_left))),
   fun h => h 0 2 (by decide) (by decide) (by decide)
     (IsAncestor.step (c := ⟨2, 2, 3, some 1⟩) (p := ⟨1, 1, 2, some 0⟩) rfl rfl rfl (IsAncestor.direct (c := ⟨1, 1, 2, some 0⟩) (p := ⟨0, 0, 1, none⟩) rfl rfl rfl))⟩
def postFixOnEvictIdleBatches (evicted : List HopNode) : List (List HopNode) := if evicted.isEmpty then [] else [sortLeavesFirst evicted]
theorem onEvictIdle_single_batch_leaves_first (f : PoolForest) (hwf : WellFormedForest f) (evicted : List HopNode)
    (hin : ∀ n ∈ evicted, f.nodes n.id = some n) :
    ∀ ord, AdmissibleCloseOrder (postFixOnEvictIdleBatches evicted) ord → IsReverseToposort f ord := by
  have hnil : ∀ {xs out : List HopNode}, Interleave xs [] out → out = xs := fun {xs} => by
    induction xs with | nil => intro out h; cases h <;> rfl | cons a as ih => intro out h; cases h with | nil_right => rfl | left h' => exact congrArg (a :: ·) (ih h')
  intro ord hadm; unfold postFixOnEvictIdleBatches at hadm; split at hadm
  · cases hadm; intro _ _ hi; cases hi
  · cases hadm with | cons h0 hint => cases h0; rw [hnil hint]; exact sortLeavesFirst_reverse_toposort f hwf evicted hin

/-! ### 2. `ringQueue` Machine-Width `Int32` Arithmetic, FIFO Refinement & Tail Clearing -/
def ringInitCap32 : Int32 := 8
def preFixNextCap32 (cur : Int32) : Int32 := let d := cur * (2 : Int32); if d < ringInitCap32 then ringInitCap32 else d
theorem preFix_grow_int32_overflow :
    let cur : Int32 := 1073741824
    (cur * (2 : Int32)).toInt = -(2 ^ 31) ∧ preFixNextCap32 cur = (8 : Int32) ∧ (preFixNextCap32 cur).toInt < cur.toInt := by decide
def postFixNextCap32 (cur maxCap : Int32) : Option Int32 :=
  if cur < 0 || maxCap < ringInitCap32 || cur ≥ maxCap then none
  else if cur < ringInitCap32 then some ringInitCap32 else if cur ≤ maxCap / (2 : Int32) then some (cur * (2 : Int32)) else some maxCap
theorem postFix_nextRingCap32_grows_without_overflow (cur maxCap next : Int32)
    (h : postFixNextCap32 cur maxCap = some next) : cur.toInt < next.toInt ∧ next.toInt ≤ maxCap.toInt := by
  have hcurM := Int32.toInt_le cur; have hmaxM := Int32.toInt_le maxCap; have hmv := Int32.toInt_maxValue
  have h0 : (0 : Int32).toInt = 0 := (by decide); have h2 : (2 : Int32).toInt = 2 := (by decide); have h8 : (8 : Int32).toInt = 8 := (by decide)
  unfold postFixNextCap32 ringInitCap32 at h; split at h; · cases h
  · rename_i hbad; simp only [Bool.or_eq_true, decide_eq_true_eq, not_or, Int32.lt_iff_toInt_lt, Int32.le_iff_toInt_le, h0, h8] at hbad
    rcases hbad with ⟨⟨hcur0, hmax8⟩, hltMax⟩; split at h
    · cases h; rename_i hlt8; rw [Int32.lt_iff_toInt_lt, h8] at hlt8; omega
    · rename_i hge8; rw [Int32.lt_iff_toInt_lt, h8] at hge8; split at h
      · cases h; rename_i hhalf; rw [Int32.le_iff_toInt_le] at hhalf
        have hdiv : (maxCap / (2 : Int32)).toInt = maxCap.toInt / 2 := by rw [Int32.toInt_div, h2, Int.tdiv_eq_ediv_of_nonneg (by omega)]; exact Int.bmod_eq_of_le (by omega) (by omega)
        have hmul : (cur * (2 : Int32)).toInt = cur.toInt * 2 := by rw [Int32.toInt_mul, h2]; exact Int.bmod_eq_of_le (by omega) (by omega)
        omega
      · cases h; omega
def tailIdx32 (head count cap : Int32) : Int32 := let rem := cap - head; if count < rem then head + count else count - rem
theorem tailIdx32_exact_no_overflow (head count cap : Int32)
    (h0 : 0 ≤ head.toInt) (hh : head.toInt < cap.toInt) (hc0 : 0 ≤ count.toInt) (hc : count.toInt < cap.toInt) :
    (tailIdx32 head count cap).toInt = (head.toInt + count.toInt) % cap.toInt := by
  have hcapM := Int32.toInt_le cap; have hmv := Int32.toInt_maxValue
  have hrem : (cap - head).toInt = cap.toInt - head.toInt := by rw [Int32.toInt_sub]; exact Int.bmod_eq_of_le (by omega) (by omega)
  unfold tailIdx32; dsimp only; split
  · rename_i hlt; rw [Int32.lt_iff_toInt_lt, hrem] at hlt
    have hadd : (head + count).toInt = head.toInt + count.toInt := by rw [Int32.toInt_add]; exact Int.bmod_eq_of_le (by omega) (by omega)
    rw [hadd, Int.emod_eq_of_lt (by omega) (by omega)]
  · rename_i hge; rw [Int32.lt_iff_toInt_lt, hrem] at hge
    have hsub : (count - (cap - head)).toInt = count.toInt - (cap.toInt - head.toInt) := by rw [Int32.toInt_sub, hrem]; exact Int.bmod_eq_of_le (by omega) (by omega)
    rw [hsub]; have hm : (head.toInt + count.toInt) % cap.toInt = ((head.toInt + count.toInt - cap.toInt) + cap.toInt) % cap.toInt := by congr 1; omega
    rw [hm, Int.add_emod_right, Int.emod_eq_of_lt (by omega) (by omega)]; omega

structure Ring (α : Type) where
  buf : List (Option α)
  head : Nat
  count : Nat
structure SliceBuf (α : Type) where
  data : List (Option α)
  len : Nat
def Ring.empty {α : Type} : Ring α := ⟨[], 0, 0⟩
def Ring.slot {α : Type} (q : Ring α) (off : Nat) : Option α := (q.buf[(q.head + off) % q.buf.length]?).join
def Ring.toFIFO {α : Type} (q : Ring α) : List α := (List.range q.count).filterMap (q.slot ·)
def RingInv {α : Type} (q : Ring α) : Prop :=
  q.count ≤ q.buf.length ∧ (q.buf.length = 0 → q.head = 0) ∧ (q.buf.length > 0 → q.head < q.buf.length) ∧
  (∀ off, off < q.count → (q.slot off).isSome = true) ∧ (∀ off, q.count ≤ off → off < q.buf.length → q.slot off = none)
def Ring.orderedSlice {α : Type} (q : Ring α) : List (Option α) := (List.range q.count).map (q.slot ·)
def Ring.resize {α : Type} (q : Ring α) (newCap : Nat) : Ring α := ⟨q.orderedSlice ++ List.replicate (newCap - q.count) none, 0, q.count⟩
def Ring.push {α : Type} (q : Ring α) (v : α) : Ring α :=
  let q' := if q.count = q.buf.length then q.resize (max 8 (q.buf.length * 2)) else q
  ⟨q'.buf.set ((q'.head + q'.count) % q'.buf.length) (some v), q'.head, q'.count + 1⟩
def Ring.pop {α : Type} (q : Ring α) : Option α × Ring α :=
  if q.count = 0 then (none, q) else (q.slot 0, ⟨q.buf.set q.head none, (q.head + 1) % q.buf.length, q.count - 1⟩)
def preFixPopAll {α : Type} (q : Ring α) (dst : SliceBuf α) : SliceBuf α × Ring α :=
  (⟨if dst.data.length < q.count then q.orderedSlice else q.orderedSlice ++ dst.data.drop q.count, q.count⟩, ⟨List.replicate q.buf.length none, 0, 0⟩)
def postFixPopAll {α : Type} (q : Ring α) (dst : SliceBuf α) : SliceBuf α × Ring α :=
  (⟨if dst.data.length < q.count then q.orderedSlice else q.orderedSlice ++ List.replicate (dst.data.length - q.count) none, q.count⟩, ⟨List.replicate q.buf.length none, 0, 0⟩)
theorem preFix_popAll_retains_stale_tail :
    let q : Ring Nat := ⟨[some 42, none], 0, 1⟩; let dst : SliceBuf Nat := ⟨[some 1, some 2, some 3], 3⟩
    let (out, _) := preFixPopAll q dst; out.len = 1 ∧ out.data[1]? = some (some 2) ∧ out.data[2]? = some (some 3) := by decide
private theorem filterMap_ext {α β : Type} {f g : α → Option β} : ∀ {xs : List α}, (∀ x ∈ xs, f x = g x) → xs.filterMap f = xs.filterMap g
  | [], _ => rfl | x :: xs, h => by simp only [List.filterMap_cons, h x (List.mem_cons_self ..)]; cases g x <;> simp [filterMap_ext (fun y hy => h y (List.mem_cons_of_mem _ hy))]
private theorem mod_add_ne {h a b m : Nat} (ha : a < m) (hb : b < m) (hne : a ≠ b) : (h + a) % m ≠ (h + b) % m := by
  intro heq; have h1 := Nat.div_add_mod (h + a) m; have h2 := Nat.div_add_mod (h + b) m
  have hq : (h + a) / m = (h + b) / m := by
    by_cases hlt : (h + a) / m < (h + b) / m; · (have := Nat.mul_le_mul_left m hlt; rw [Nat.mul_succ] at this; omega)
    by_cases hgt : (h + b) / m < (h + a) / m; · (have := Nat.mul_le_mul_left m hgt; rw [Nat.mul_succ] at this; omega)
    omega
  rw [hq, heq] at h1; omega
private theorem ring_mod_succ {h m off : Nat} : ((h + 1) % m + off) % m = (h + (off + 1)) % m := by rw [Nat.add_mod, Nat.mod_mod, ← Nat.add_mod]; congr 1; omega
private theorem ring_push_spec {α : Type} (q : Ring α) (v : α) (hinv : RingInv q) :
    RingInv (q.push v) ∧ (q.push v).toFIFO = q.toFIFO ++ [v] := by
  have hres : ∀ newCap, q.count ≤ newCap → RingInv (q.resize newCap) ∧ (q.resize newCap).toFIFO = q.toFIFO := fun newCap hcap => by
    have hlen : (q.resize newCap).buf.length = newCap := by simp [Ring.resize, Ring.orderedSlice]; omega
    have hslot : ∀ off, off < newCap → (q.resize newCap).slot off = if off < q.count then q.slot off else none := fun off hoff => by
      simp only [Ring.slot, hlen]; dsimp only [Ring.resize]; rw [show (0 + off) % newCap = off from by rw [Nat.zero_add, Nat.mod_eq_of_lt hoff]]
      simp only [Ring.orderedSlice]; split
      · rw [List.getElem?_append_left (by simp; omega)]; simp [‹off < q.count›, Ring.slot]
      · rw [List.getElem?_append_right (by simp; omega)]; simp [show off - q.count < newCap - q.count by omega]
    refine ⟨⟨by rw [hlen]; exact hcap, fun _ => rfl, fun hp => hp,
      fun off hoff => by dsimp [Ring.resize] at hoff; rw [hslot off (by omega)]; simp [hoff, hinv.2.2.2.1 off hoff],
      fun off hge hoff => by rw [hlen] at hoff; dsimp [Ring.resize] at hge; rw [hslot off hoff]; simp [show ¬(off < q.count) by omega]⟩,
      filterMap_ext fun off hoff => by have hlt : off < q.count := (by simpa [Ring.resize] using List.mem_range.mp hoff); rw [hslot off (by omega)]; simp [hlt]⟩
  suffices hst : ∀ (r : Ring α), RingInv r → r.count < r.buf.length →
      let r' : Ring α := ⟨r.buf.set ((r.head + r.count) % r.buf.length) (some v), r.head, r.count + 1⟩
      RingInv r' ∧ r'.toFIFO = r.toFIFO ++ [v] by
    unfold Ring.push; dsimp only; split
    · have ⟨hr, hf⟩ := hres _ (by omega : q.count ≤ max 8 (q.buf.length * 2)); have ⟨h1, h2⟩ := hst _ hr (by simp [Ring.resize, Ring.orderedSlice]; omega); exact ⟨h1, by rw [h2, hf]⟩
    · exact hst q hinv (by have := hinv.1; omega)
  intro r hr hlt; have hpos : r.buf.length > 0 := by omega
  refine ⟨⟨by simp; omega, fun h => absurd (by simpa using h) (Nat.ne_of_gt hpos), fun _ => by simp; exact hr.2.2.1 hpos,
    fun off hoff => by dsimp only at hoff; by_cases heq : off = r.count; · (subst heq; simp [Ring.slot, List.getElem?_set_self (Nat.mod_lt _ hpos)])
                       · simp only [Ring.slot, List.length_set]; rw [List.getElem?_set_ne (mod_add_ne hlt (by omega) (Ne.symm heq))]; exact hr.2.2.2.1 off (by omega),
    fun off hge hoff => by dsimp only at hge hoff; simp only [List.length_set] at hoff; simp only [Ring.slot, List.length_set]; rw [List.getElem?_set_ne (mod_add_ne hlt hoff (by omega))]; exact hr.2.2.2.2 off (by omega) hoff⟩, ?_⟩
  simp only [Ring.toFIFO, List.range_succ, List.filterMap_append]; congr 1
  · exact filterMap_ext fun off hoff => by have hlt' := List.mem_range.mp hoff; simp only [Ring.slot, List.length_set]; rw [List.getElem?_set_ne (mod_add_ne hlt (by omega) (by omega))]
  · simp [Ring.slot, List.getElem?_set_self (Nat.mod_lt _ hpos)]
theorem ring_inv_preserved {α : Type} :
    RingInv (Ring.empty : Ring α) ∧ (∀ (q : Ring α) (v : α), RingInv q → RingInv (q.push v)) ∧
    (∀ (q : Ring α), RingInv q → RingInv (q.pop).2) ∧ (∀ (q : Ring α) (dst : SliceBuf α), RingInv q → RingInv (postFixPopAll q dst).2) := by
  refine ⟨⟨Nat.le_refl 0, fun _ => rfl, fun h => (by cases h), fun _ h => (by cases h), fun _ _ h => (by cases h)⟩, fun q v h => (ring_push_spec q v h).1, ?_, ?_⟩
  · intro q hinv; unfold Ring.pop; split; · exact hinv
    · rename_i hne0; have hpos : q.buf.length > 0 := by have := hinv.1; omega
      have hhead := hinv.2.2.1 hpos; dsimp only
      have hne0' : ∀ off, off + 1 < q.buf.length → q.head ≠ (q.head + (off + 1)) % q.buf.length := fun off hlt => by
        have := mod_add_ne (h := q.head) (a := 0) (b := off + 1) hpos hlt (by omega); rwa [Nat.add_zero, Nat.mod_eq_of_lt hhead] at this
      refine ⟨by simp; have := hinv.1; omega, fun h => absurd (by simpa using h) (Nat.ne_of_gt hpos), fun _ => by simp [Nat.mod_lt _ hpos],
        fun off hoff => by dsimp only at hoff; simp only [Ring.slot, List.length_set, ring_mod_succ]; rw [List.getElem?_set_ne (hne0' off (by have := hinv.1; omega))]; exact hinv.2.2.2.1 (off + 1) (by omega),
        fun off hge hoff => by dsimp only at hge hoff; simp only [List.length_set] at hoff; simp only [Ring.slot, List.length_set, ring_mod_succ]
                               by_cases hlast : off + 1 = q.buf.length
                               · rw [show (q.head + (off + 1)) % q.buf.length = q.head by rw [hlast, Nat.add_mod_right, Nat.mod_eq_of_lt hhead], List.getElem?_set_self hhead]; rfl
                               · rw [List.getElem?_set_ne (hne0' off (by omega))]; exact hinv.2.2.2.2 (off + 1) (by omega) (by omega)⟩
  · intro q dst _; dsimp only [postFixPopAll]; refine ⟨Nat.zero_le _, fun _ => rfl, fun h => h, fun _ h => (by cases h), fun off _ hoff => ?_⟩
    simp only [Ring.slot, List.length_replicate, List.getElem?_replicate] at hoff ⊢; split <;> rfl
theorem ring_refines_fifo {α : Type} (q : Ring α) (hinv : RingInv q) :
    (∀ v, (q.push v).toFIFO = q.toFIFO ++ [v]) ∧ (q.count > 0 → ∃ x, (q.pop).1 = some x ∧ q.toFIFO = x :: (q.pop).2.toFIFO) ∧
    (∀ dst, (postFixPopAll q dst).1.data.filterMap id = q.toFIFO ∧ (postFixPopAll q dst).2.toFIFO = []) := by
  refine ⟨fun v => (ring_push_spec q v hinv).2, ?_, ?_⟩
  · intro hposC; have hpos : q.buf.length > 0 := by have := hinv.1; omega
    have hhead := hinv.2.2.1 hpos; rcases Option.isSome_iff_exists.mp (hinv.2.2.2.1 0 hposC) with ⟨x, hx⟩
    refine ⟨x, by simp [Ring.pop, Nat.ne_of_gt hposC, hx], ?_⟩; simp only [Ring.pop, Nat.ne_of_gt hposC, ↓reduceIte, Ring.toFIFO]
    obtain ⟨k, hk⟩ := Nat.exists_eq_succ_of_ne_zero (Nat.ne_of_gt hposC)
    rw [hk, List.range_succ_eq_map, List.filterMap_cons, hx]; simp only [Nat.succ_sub_one, List.filterMap_map]
    congr 1; exact filterMap_ext fun off hoff => by
      have hlt := List.mem_range.mp hoff; simp only [Function.comp, Ring.slot, List.length_set, ring_mod_succ]
      have hne : q.head ≠ (q.head + (off + 1)) % q.buf.length := by
        have := mod_add_ne (h := q.head) (a := 0) (b := off + 1) hpos (by have := hinv.1; omega) (by omega); rwa [Nat.add_zero, Nat.mod_eq_of_lt hhead] at this
      rw [List.getElem?_set_ne hne]
  · intro dst; refine ⟨?_, by simp [postFixPopAll, Ring.toFIFO]⟩
    simp only [postFixPopAll, Ring.orderedSlice, Ring.toFIFO]; split; · rw [List.filterMap_map]; rfl
    · rw [List.filterMap_append, List.filterMap_map]
      have hrep : ∀ n, (List.replicate n (none : Option α)).filterMap id = [] := fun n => by induction n with | zero => rfl | succ n ih => simp [List.replicate, ih]
      rw [hrep, List.append_nil]; rfl
theorem popAll_tail_cleared {α : Type} (q : Ring α) (dst : SliceBuf α) :
    let (out, q') := postFixPopAll q dst
    (∀ i (hi : i < out.data.length), out.len ≤ i → out.data[i] = none) ∧ (∀ x ∈ q'.buf, x = none) := by
  refine ⟨fun i hi hge => ?_, fun _ hx => List.eq_of_mem_replicate hx⟩
  simp only [Ring.orderedSlice] at hi hge ⊢; by_cases hlt : dst.data.length < q.count; · (simp [hlt] at hi; omega)
  · simp only [hlt, ↓reduceIte] at hi ⊢; rw [List.getElem_append_right (by simp; omega)]; simp

/-! ### 3. `autotmpl` Fuel-Bounded Evaluator & JavaScript Escaping -/
inductive TmplNode where
  | text (bytes : Nat) | seq (a b : TmplNode) | rangeInt (n : Nat) (body : TmplNode) | call (id : Nat)
def dagEnv : Nat → TmplNode | 0 => .text 0 | k + 1 => .seq (.call k) (.call k)
def dagCalls : Nat → Nat | 0 => 1 | k + 1 => dagCalls k + dagCalls k
def dagOutputBytes : Nat → Nat | 0 => 0 | k + 1 => dagOutputBytes k + dagOutputBytes k
theorem preFix_dag_zero_byte_exponential :
    (∀ k, dagCalls k = 2 ^ k ∧ dagOutputBytes k = 0) ∧ (35 < 10000 ∧ dagCalls 35 > 100000 ∧ dagOutputBytes 35 = 0) := by
  have hgen : ∀ k, dagCalls k = 2 ^ k ∧ dagOutputBytes k = 0 := fun k => by
    induction k with | zero => exact ⟨rfl, rfl⟩ | succ k ih => exact ⟨by simp only [dagCalls, ih.1, Nat.pow_succ]; omega, by simp [dagOutputBytes, ih.2]⟩
  exact ⟨hgen, by omega, by rw [(hgen 35).1]; decide, (hgen 35).2⟩
theorem preFix_range_zero_byte_dos : (2 ^ 63 - 1) * 0 = 0 ∧ (2 ^ 63 - 1) > 100000 := by decide
inductive EvalStatus where | ok | outOfFuel | depthExceeded deriving DecidableEq, Repr
def evalFuel (env : Nat → TmplNode) : Nat → Nat → TmplNode → EvalStatus × Nat
  | 0, _, _ => (.outOfFuel, 0) | fuel + 1, _, .text _ => (.ok, fuel)
  | fuel + 1, depth, .seq a b => match evalFuel env fuel depth a with | (.ok, rem) => evalFuel env rem depth b | err => err
  | fuel + 1, depth, .rangeInt n body => evalRange env fuel depth n body
  | fuel + 1, depth, .call id => if depth = 0 then (.depthExceeded, fuel) else evalFuel env fuel (depth - 1) (env id)
where
  evalRange (env : Nat → TmplNode) : Nat → Nat → Nat → TmplNode → EvalStatus × Nat
    | fuel, _, 0, _ => (.ok, fuel) | 0, _, _ + 1, _ => (.outOfFuel, 0)
    | fuel + 1, depth, n + 1, body => match evalFuel env fuel depth body with | (.ok, rem) => evalRange env rem depth n body | err => err
theorem eval_fuel_bounded (env : Nat → TmplNode) :
    (∀ fuel depth node, (evalFuel env fuel depth node).2 ≤ fuel) ∧
    (∀ fuel depth n body, fuel < n → (evalFuel env fuel depth (.rangeInt n body)).1 ≠ .ok) ∧
    (∀ fuel depth k, fuel < 2 ^ k → (evalFuel dagEnv fuel depth (.call k)).1 ≠ .ok) := by
  have hmono : ∀ e fuel, (∀ depth node, (evalFuel e fuel depth node).2 ≤ fuel) ∧ (∀ depth n body, (evalFuel.evalRange e fuel depth n body).2 ≤ fuel) := fun e fuel => by
    induction fuel using Nat.strongRecOn with | ind fuel ih =>
      refine ⟨fun depth node => ?_, fun depth n body => ?_⟩
      · cases fuel with | zero => simp [evalFuel] | succ f => cases node with
        | text _ => simp [evalFuel]
        | seq a b => simp only [evalFuel]; have h1 := (ih f (Nat.lt_succ_self f)).1 depth a
                     cases hres : evalFuel e f depth a with | mk st rem => rw [hres] at h1; cases st with | ok => exact Nat.le_trans ((ih rem (by omega)).1 depth b) (by omega) | _ => exact Nat.le_trans h1 (Nat.le_succ f)
        | rangeInt n body => simp only [evalFuel]; exact Nat.le_trans ((ih f (Nat.lt_succ_self f)).2 depth n body) (Nat.le_succ f)
        | call id => simp only [evalFuel]; split; exact Nat.le_succ f; exact Nat.le_trans ((ih f (Nat.lt_succ_self f)).1 (depth - 1) (e id)) (Nat.le_succ f)
      · cases n with | zero => simp [evalFuel.evalRange] | succ m => cases fuel with | zero => simp [evalFuel.evalRange] | succ f =>
          simp only [evalFuel.evalRange]; have h1 := (ih f (Nat.lt_succ_self f)).1 depth body
          cases hres : evalFuel e f depth body with | mk st rem => rw [hres] at h1; cases st with | ok => exact Nat.le_trans ((ih rem (by omega)).2 depth m body) (by omega) | _ => exact Nat.le_trans h1 (Nat.le_succ f)
  have hrange : ∀ fuel depth n body, fuel < n → (evalFuel.evalRange env fuel depth n body).1 ≠ .ok := fun fuel => by
    induction fuel using Nat.strongRecOn with | ind fuel ih =>
      intro depth n body hlt; cases n with | zero => omega | succ m => cases fuel with | zero => simp [evalFuel.evalRange] | succ f =>
        simp only [evalFuel.evalRange]; have hle := (hmono env f).1 depth body
        cases hres : evalFuel env f depth body with | mk st rem => rw [hres] at hle; cases st with | ok => exact ih rem (by omega) depth m body (by omega) | _ => simp
  have hdag : ∀ k fuel depth rem, evalFuel dagEnv fuel depth (dagEnv k) = (.ok, rem) → rem + 2 ^ k ≤ fuel := fun k => by
    induction k with
    | zero => intro fuel depth rem h; cases fuel with | zero => simp [dagEnv, evalFuel] at h | succ f => simp [dagEnv, evalFuel] at h; omega
    | succ k ih => intro fuel depth rem h; cases fuel with | zero => simp [dagEnv, evalFuel] at h | succ f =>
        simp only [dagEnv, evalFuel] at h; cases h1 : evalFuel dagEnv f depth (.call k) with | mk st1 r1 =>
          rw [h1] at h; cases st1 with
          | ok => have hc : ∀ g d r, evalFuel dagEnv g d (.call k) = (.ok, r) → r + 2 ^ k ≤ g := fun g d r h' => by cases g with | zero => simp [evalFuel] at h' | succ g' => simp only [evalFuel] at h'; split at h'; cases h'; have := ih g' (d - 1) r h'; omega
                  have := hc f depth r1 h1; have := hc r1 depth rem h; simp only [Nat.pow_succ]; omega
          | _ => cases h
  refine ⟨fun f => (hmono env f).1, fun fuel depth n body hlt => ?_, fun fuel depth k hlt hok => ?_⟩
  · cases fuel with | zero => simp [evalFuel] | succ f => simpa [evalFuel] using hrange f depth n body (by omega)
  · cases hres : evalFuel dagEnv fuel depth (.call k) with | mk st rem =>
      rw [hres] at hok; cases st <;> try cases hok
      cases fuel with | zero => simp [evalFuel] at hres | succ f => simp only [evalFuel] at hres; split at hres; cases hres; have := hdag k f (depth - 1) rem hres; omega

inductive JSSym where
  | ascii (b : Nat) (hb : b < 128) | invalidByte (b : Nat) (hb : 128 ≤ b ∧ b < 256)
  | bmp (r : Nat) (hlo : 128 ≤ r) (hhi : r ≤ 0xFFFF) (printable : Bool) (hns : r < 0xD800 ∨ 0xDFFF < r)
  | nonBmp (r : Nat) (hlo : 0x10000 ≤ r) (hhi : r ≤ 0x10FFFF) (printable : Bool)
inductive OutElem where | ch (c : Nat) | rawInvalid (b : Nat) deriving DecidableEq, Repr
def isASCIISpecialPunct (b : Nat) : Bool := b == 0x5C || b == 0x27 || b == 0x22 || b == 0x3C || b == 0x3E || b == 0x26 || b == 0x3D
def hexDigit (n : Nat) : Nat := if n < 10 then 48 + n else 55 + n
def parseHex (c : Nat) : Option Nat := if 48 ≤ c ∧ c ≤ 57 then some (c - 48) else if 65 ≤ c ∧ c ≤ 70 then some (c - 55) else none
def fmtU4 (u : Nat) : List OutElem := [.ch 92, .ch 117, .ch (hexDigit ((u / 4096) % 16)), .ch (hexDigit ((u / 256) % 16)), .ch (hexDigit ((u / 16) % 16)), .ch (hexDigit (u % 16))]
def fmtU5 (r : Nat) : List OutElem := [.ch 92, .ch 117, .ch (hexDigit ((r / 65536) % 16)), .ch (hexDigit ((r / 4096) % 16)), .ch (hexDigit ((r / 256) % 16)), .ch (hexDigit ((r / 16) % 16)), .ch (hexDigit (r % 16))]
def encodeASCII (b : Nat) : List OutElem := if b == 0x5C then [.ch 92, .ch 92] else if b == 0x27 then [.ch 92, .ch 39] else if b == 0x22 then [.ch 92, .ch 34] else fmtU4 b
def utf16High (r : Nat) : Nat := 0xD800 + (r - 0x10000) / 0x400
def utf16Low  (r : Nat) : Nat := 0xDC00 + (r - 0x10000) % 0x400
theorem utf16_surrogate_roundtrip (r : Nat) (hlo : 0x10000 ≤ r) (hhi : r ≤ 0x10FFFF) :
    0xD800 ≤ utf16High r ∧ utf16High r ≤ 0xDBFF ∧ 0xDC00 ≤ utf16Low r ∧ utf16Low r ≤ 0xDFFF ∧
    0x10000 + (utf16High r - 0xD800) * 0x400 + (utf16Low r - 0xDC00) = r := by unfold utf16High utf16Low; omega
def parseHex4 (d3 d2 d1 d0 : Nat) : Option Nat := match parseHex d3, parseHex d2, parseHex d1, parseHex d0 with
  | some a, some b, some c, some d => some (a * 4096 + b * 256 + c * 16 + d) | _, _, _, _ => none
/-- Independent character-level ECMA-262 JS string literal decoder (rejects raw controls, DEL, specials, invalid UTF-8, unpaired surrogates). -/
def decodeJS : List OutElem → Option (List Nat)
  | [] => some [] | .rawInvalid _ :: _ => none
  | .ch c :: rest => if c = 92 then match rest with
      | .ch 92 :: r => (92 :: ·) <$> decodeJS r | .ch 39 :: r => (39 :: ·) <$> decodeJS r | .ch 34 :: r => (34 :: ·) <$> decodeJS r
      | .ch 117 :: .ch d3 :: .ch d2 :: .ch d1 :: .ch d0 :: r => match parseHex4 d3 d2 d1 d0 with
        | none => none | some u => if 0xD800 ≤ u ∧ u ≤ 0xDBFF then match r with
            | .ch 92 :: .ch 117 :: .ch e3 :: .ch e2 :: .ch e1 :: .ch e0 :: r2 => match parseHex4 e3 e2 e1 e0 with
              | some lo => if 0xDC00 ≤ lo ∧ lo ≤ 0xDFFF then ((0x10000 + (u - 0xD800) * 0x400 + (lo - 0xDC00)) :: ·) <$> decodeJS r2 else none | none => none
            | _ => none
          else if 0xDC00 ≤ u ∧ u ≤ 0xDFFF then none else (u :: ·) <$> decodeJS r
      | _ => none
    else if (0x20 ≤ c ∧ c < 0x7F ∧ !isASCIISpecialPunct c) ∨ (0x80 ≤ c ∧ c ≤ 0x10FFFF ∧ (c < 0xD800 ∨ 0xDFFF < c)) then (c :: ·) <$> decodeJS rest else none
def preFixEscapeSym : JSSym → List OutElem
  | .ascii b _ => if isASCIISpecialPunct b || b < 0x20 then encodeASCII b else [.ch b] | .invalidByte b _ => [.rawInvalid b]
  | .bmp r _ _ true _ => [.ch r] | .bmp r _ _ false _ => fmtU4 r | .nonBmp r _ _ true => [.ch r] | .nonBmp r _ _ false => fmtU5 r
def postFixEscapeSym : JSSym → List OutElem
  | .ascii b _ => if isASCIISpecialPunct b || b < 0x20 || b == 0x7F then encodeASCII b else [.ch b] | .invalidByte _ _ => fmtU4 0xFFFD
  | .bmp r _ _ true _ => [.ch r] | .bmp r _ _ false _ => fmtU4 r | .nonBmp r _ _ true => [.ch r] | .nonBmp r _ _ false => fmtU4 (utf16High r) ++ fmtU4 (utf16Low r)
def expectedScalar : JSSym → Nat | .ascii b _ => b | .bmp r _ _ _ _ => r | .nonBmp r _ _ _ => r | .invalidByte _ _ => 0xFFFD
def postFixJSEscape (xs : List JSSym) : List OutElem := xs.flatMap postFixEscapeSym
theorem preFix_jsEscape_bugs : decodeJS (preFixEscapeSym (.ascii 0x7F (by decide))) = none ∧
    decodeJS (preFixEscapeSym (.invalidByte 0xFF (by decide))) = none ∧ decodeJS (preFixEscapeSym (.nonBmp 0xE0001 (by decide) (by decide) false)) = some [0xE000, 0x31] := by decide
theorem jsEscape_safe (xs : List JSSym) : decodeJS (postFixJSEscape xs) = some (xs.map expectedScalar) := by
  have hhex : ∀ n, n < 16 → parseHex (hexDigit n) = some n := fun n hn => by unfold parseHex hexDigit; split <;> split <;> first | (congr 1; omega) | (split <;> first | (congr 1; omega) | omega)
  have hp4 : ∀ u, u ≤ 0xFFFF → parseHex4 (hexDigit ((u / 4096) % 16)) (hexDigit ((u / 256) % 16)) (hexDigit ((u / 16) % 16)) (hexDigit (u % 16)) = some u := fun u hu => by simp only [parseHex4, hhex _ (Nat.mod_lt _ (by decide))]; congr 1; omega
  induction xs with | nil => rfl | cons sym rest ih =>
    change decodeJS (postFixEscapeSym sym ++ postFixJSEscape rest) = some (expectedScalar sym :: rest.map expectedScalar)
    cases sym with
    | ascii b hb =>
      simp only [postFixEscapeSym]; split
      · unfold encodeASCII
        by_cases h1 : b = 0x5C; · subst h1; simp [decodeJS, ih, expectedScalar]
        by_cases h2 : b = 0x27; · subst h2; simp [decodeJS, ih, expectedScalar]
        by_cases h3 : b = 0x22; · subst h3; simp [decodeJS, ih, expectedScalar]
        simp only [show (b == 0x5C) = false by simp [h1], show (b == 0x27) = false by simp [h2], show (b == 0x22) = false by simp [h3], Bool.false_eq_true, ↓reduceIte, fmtU4, List.cons_append, List.nil_append, decodeJS, hp4 b (by omega)]
        simp [show ¬(0xD800 ≤ b ∧ b ≤ 0xDBFF) by omega, show ¬(0xDC00 ≤ b ∧ b ≤ 0xDFFF) by omega, ih, expectedScalar]
      · rename_i hnot; simp only [isASCIISpecialPunct, Bool.or_eq_true, beq_iff_eq, decide_eq_true_eq, not_or] at hnot
        have hsp : isASCIISpecialPunct b = false := by simp [isASCIISpecialPunct]; omega
        simp only [List.singleton_append]; unfold decodeJS; simp [hsp, ih, expectedScalar, show b ≠ 92 by omega, show 0x20 ≤ b by omega, show b < 0x7F by omega]
    | bmp r hlo hhi pr hns =>
      cases pr
      · simp only [postFixEscapeSym, fmtU4, List.cons_append, List.nil_append, decodeJS, hp4 r hhi]
        simp [show ¬(0xD800 ≤ r ∧ r ≤ 0xDBFF) by omega, show ¬(0xDC00 ≤ r ∧ r ≤ 0xDFFF) by omega, ih, expectedScalar]
      · simp only [postFixEscapeSym, List.singleton_append]; unfold decodeJS; simp [show r ≠ 92 by omega, hlo, show r ≤ 0x10FFFF by omega, hns, ih, expectedScalar]
    | nonBmp r hlo hhi pr =>
      cases pr
      · have ⟨hh1, hh2, hl1, hl2, hrt⟩ := utf16_surrogate_roundtrip r hlo hhi
        simp only [postFixEscapeSym, fmtU4, List.cons_append, List.nil_append, decodeJS, hp4 (utf16High r) (by omega), hp4 (utf16Low r) (by omega), hh1, hh2, hl1, hl2, and_self, ↓reduceIte, hrt, ih, expectedScalar]; rfl
      · simp only [postFixEscapeSym, List.singleton_append]; unfold decodeJS; simp [show r ≠ 92 by omega, show 0x80 ≤ r by omega, hhi, show 0xDFFF < r by omega, ih, expectedScalar]
    | invalidByte _ _ => simp only [postFixEscapeSym, fmtU4, List.cons_append, List.nil_append, decodeJS, hp4 0xFFFD (by decide)]; simp [ih, expectedScalar]
#print axioms forest_acyclic_and_epoch_monotone
#print axioms sortLeavesFirst_reverse_toposort
#print axioms preFix_onEvictIdle_concurrent_race
#print axioms onEvictIdle_single_batch_leaves_first
#print axioms preFix_grow_int32_overflow
#print axioms postFix_nextRingCap32_grows_without_overflow
#print axioms tailIdx32_exact_no_overflow
#print axioms ring_inv_preserved
#print axioms ring_refines_fifo
#print axioms preFix_popAll_retains_stale_tail
#print axioms popAll_tail_cleared
#print axioms preFix_dag_zero_byte_exponential
#print axioms preFix_range_zero_byte_dos
#print axioms eval_fuel_bounded
#print axioms utf16_surrogate_roundtrip
#print axioms preFix_jsEscape_bugs
#print axioms jsEscape_safe
end XOps.RuntimeKernel
