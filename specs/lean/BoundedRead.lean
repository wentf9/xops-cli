/-!
  specs/lean/BoundedRead.lean — Standalone Lean 4 formal falsification & soundness spec (Slice 3G):
  Fixed-width signed `Int64` `io.LimitReader(r, maxBytes + 1)` overflow elimination,
  default-normalized entrypoints, tar framing slack saturation, and remaining-budget checks.
  Verify with: `lean specs/lean/BoundedRead.lean`
-/

namespace XOps.BoundedRead

/-! ### 1. Faithful Go `io.LimitReader` & Independent Reference Semantics -/

inductive ReadResult where
  | ok (data : List UInt8)
  | limitExceeded
  deriving DecidableEq, Repr

/-- Faithful Go stdlib `io.ReadAll(io.LimitReader(r, n))`: returns `[]` iff `n ≤ 0`. -/
def goLimitReadAll (src : List UInt8) (n : Int64) : List UInt8 :=
  if n ≤ 0 then [] else src.take n.toInt.toNat

/-- Independent mathematical reference spec over unbounded `Int`. -/
def refBoundedRead (src : List UInt8) (maxBytes : Int64) : ReadResult :=
  if (src.length : Int) ≤ maxBytes.toInt then .ok src else .limitExceeded

/-- Pre-fix Go pattern: unconditional wrapping `Int64` addition `maxBytes + 1`. -/
def preFixBoundedRead (src : List UInt8) (maxBytes : Int64) : ReadResult :=
  let data := goLimitReadAll src (maxBytes + 1)
  if Int64.ofInt data.length > maxBytes then .limitExceeded else .ok data

/-- Post-fix Go pattern: guard `maxBytes < math.MaxInt64` before `io.LimitReader(r, maxBytes + 1)`. -/
def postFixBoundedRead (src : List UInt8) (maxBytes : Int64) : ReadResult :=
  let data := if maxBytes < Int64.maxValue then goLimitReadAll src (maxBytes + 1) else src
  if Int64.ofInt data.length > maxBytes then .limitExceeded else .ok data

/-- Default-normalized helpers (`hooks_read.go`, `clikit/hooks_io.go`, `updater/archive.go`). -/
def effectiveLimit (defaultMax maxBytes : Int64) : Int64 :=
  if maxBytes ≤ 0 then defaultMax else maxBytes
def preFixNormalizedRead (defaultMax : Int64) (src : List UInt8) (maxBytes : Int64) : ReadResult :=
  preFixBoundedRead src (effectiveLimit defaultMax maxBytes)
def postFixNormalizedRead (defaultMax : Int64) (src : List UInt8) (maxBytes : Int64) : ReadResult :=
  postFixBoundedRead src (effectiveLimit defaultMax maxBytes)
def refNormalizedRead (defaultMax : Int64) (src : List UInt8) (maxBytes : Int64) : ReadResult :=
  refBoundedRead src (effectiveLimit defaultMax maxBytes)

/-! ### 2. Tar Framing Slack (`archive.go`) & Cumulative Budget (`parser.go`, `xlsx.go`) -/

def preFixTarStreamLimit (maxBytes slack : Int64) : Int64 :=
  let s := maxBytes + slack; if s < maxBytes then maxBytes else s
def postFixTarStreamLimit (maxBytes slack : Int64) : Int64 :=
  if maxBytes ≤ Int64.maxValue - slack then maxBytes + slack else Int64.maxValue
def preFixTotalExceeds (totalRead chunkLen maxTotal : Int64) : Bool :=
  totalRead + chunkLen > maxTotal
def postFixTotalExceeds (totalRead chunkLen maxTotal : Int64) : Bool :=
  chunkLen > maxTotal - totalRead

/-! ### 3. Pre-Fix Falsification Witnesses -/

theorem counterexample_maxint64_wraps_to_minint64 :
    Int64.maxValue + 1 = Int64.minValue ∧ Int64.maxValue + 1 ≤ 0 := by decide
theorem counterexample_prefix_silent_zero_truncation :
    let payload : List UInt8 := [0x68, 0x65, 0x6c, 0x6c, 0x6f]
    preFixBoundedRead payload Int64.maxValue = .ok [] ∧
    refBoundedRead payload Int64.maxValue = .ok payload := by decide
theorem counterexample_prefix_normalized_silent_truncation :
    let payload : List UInt8 := [0x78, 0x6f, 0x70, 0x73]
    preFixNormalizedRead (16 * 1024 * 1024) payload Int64.maxValue = .ok [] ∧
    refNormalizedRead (16 * 1024 * 1024) payload Int64.maxValue = .ok payload := by decide
theorem counterexample_prefix_tar_slack_loses_headroom :
    preFixTarStreamLimit (Int64.maxValue - 10) 65536 = Int64.maxValue - 10 ∧
    postFixTarStreamLimit (Int64.maxValue - 10) 65536 = Int64.maxValue := by decide
theorem counterexample_prefix_total_add_overflow :
    preFixTotalExceeds 100 Int64.maxValue Int64.maxValue = false ∧
    postFixTotalExceeds 100 Int64.maxValue Int64.maxValue = true := by decide

/-- Universal pre-fix failure: at `MaxInt64`, ANY non-empty Go-representable stream
    is silently truncated to `[]` instead of preserved. -/
theorem prefix_maxint64_truncates_every_nonempty_stream (src : List UInt8)
    (hne : src ≠ []) (hfit : (src.length : Int) ≤ Int64.maxValue.toInt) :
    preFixBoundedRead src Int64.maxValue = .ok [] ∧
    preFixBoundedRead src Int64.maxValue ≠ refBoundedRead src Int64.maxValue := by
  have hwrap : Int64.maxValue + 1 ≤ 0 := counterexample_maxint64_wraps_to_minint64.2
  have hpre : preFixBoundedRead src Int64.maxValue = .ok [] := by
    unfold preFixBoundedRead goLimitReadAll; simp [hwrap]
  have href : refBoundedRead src Int64.maxValue = .ok src := by
    unfold refBoundedRead; simp [hfit]
  refine ⟨hpre, ?_⟩
  rw [hpre, href]; intro h; exact hne (ReadResult.ok.inj h).symm

/-! ### 4. Fixed-Width `Int64` Arithmetic Helpers -/

private theorem int64_zero_toInt : (0 : Int64).toInt = 0 := by decide
private theorem int64_one_toInt : (1 : Int64).toInt = 1 := by decide
private theorem int64_max_toInt : Int64.maxValue.toInt = 2 ^ 63 - 1 := by decide

private theorem int64_toInt_bounds (x : Int64) :
    -(2 ^ 63 : Int) ≤ x.toInt ∧ x.toInt ≤ Int64.maxValue.toInt := by
  have h1 := x.le_toInt; have h2 := x.toInt_lt; have hmax := int64_max_toInt; omega
private theorem int64_add_exact {a b : Int64}
    (hlo : -(2 ^ 63 : Int) ≤ a.toInt + b.toInt) (hhi : a.toInt + b.toInt < 2 ^ 63) :
    (a + b).toInt = a.toInt + b.toInt := by rw [Int64.toInt_add]; exact Int.bmod_eq_of_le hlo hhi
private theorem int64_sub_exact {a b : Int64}
    (hlo : -(2 ^ 63 : Int) ≤ a.toInt - b.toInt) (hhi : a.toInt - b.toInt < 2 ^ 63) :
    (a - b).toInt = a.toInt - b.toInt := by rw [Int64.toInt_sub]; exact Int.bmod_eq_of_le hlo hhi
private theorem int64_ofInt_exact {n : Int}
    (hlo : -(2 ^ 63 : Int) ≤ n) (hhi : n < 2 ^ 63) :
    (Int64.ofInt n).toInt = n := by rw [Int64.toInt_ofInt]; exact Int.bmod_eq_of_le hlo hhi

/-! ### 5. Post-Fix Soundness Across All Signed `Int64` Regimes -/

/-- Regime 1 (`maxBytes ≤ 0`): exact for every stream (no length assumption). -/
theorem boundedRead_nonpositive (src : List UInt8) (maxBytes : Int64) (hle : maxBytes ≤ 0) :
    postFixBoundedRead src maxBytes = refBoundedRead src maxBytes := by
  have hmaxI := int64_max_toInt; have h0I := int64_zero_toInt; have h1I := int64_one_toInt
  have hleI : maxBytes.toInt ≤ 0 := by have := Int64.le_iff_toInt_le.mp hle; omega
  have hloI := (int64_toInt_bounds maxBytes).1
  have hltMax : maxBytes < Int64.maxValue := by rw [Int64.lt_iff_toInt_lt]; omega
  have hadd : (maxBytes + 1).toInt = maxBytes.toInt + 1 := int64_add_exact (by omega) (by omega)
  unfold postFixBoundedRead refBoundedRead goLimitReadAll; simp only [hltMax, ↓reduceIte]
  by_cases hneg : maxBytes.toInt < 0
  · have haddLe : maxBytes + 1 ≤ 0 := by rw [Int64.le_iff_toInt_le]; omega
    have hlt0 : maxBytes < 0 := by rw [Int64.lt_iff_toInt_lt]; omega
    have hnot : ¬((src.length : Int) ≤ maxBytes.toInt) := by omega
    simp [haddLe, hlt0, hnot]
  · have hzero : maxBytes.toInt = 0 := by omega
    have hnotLe : ¬(maxBytes + 1 ≤ 0) := by rw [Int64.le_iff_toInt_le]; omega
    have hnotLt0 : ¬(maxBytes < 0) := by rw [Int64.lt_iff_toInt_lt]; omega
    have hlt1 : maxBytes < 1 := by rw [Int64.lt_iff_toInt_lt]; omega
    simp only [hnotLe, ↓reduceIte, hadd, hzero]
    cases src with | nil => simp [hnotLt0] | cons b bs => simp [hlt1]

/-- Regime 2 (`0 < maxBytes < MaxInt64`): exact for every stream (unbounded length),
    and caps bytes read at `maxBytes + 1`. -/
theorem boundedRead_positive_lt_max (src : List UInt8) (maxBytes : Int64)
    (hpos : (0 : Int64) < maxBytes) (hlt : maxBytes < Int64.maxValue) :
    postFixBoundedRead src maxBytes = refBoundedRead src maxBytes ∧
    ((goLimitReadAll src (maxBytes + 1)).length : Int) ≤ maxBytes.toInt + 1 := by
  have hmaxI := int64_max_toInt; have h0I := int64_zero_toInt; have h1I := int64_one_toInt
  have hposI : 0 < maxBytes.toInt := by have := Int64.lt_iff_toInt_lt.mp hpos; omega
  have hltI : maxBytes.toInt < Int64.maxValue.toInt := Int64.lt_iff_toInt_lt.mp hlt
  have hadd : (maxBytes + 1).toInt = maxBytes.toInt + 1 := int64_add_exact (by omega) (by omega)
  have hnotLe : ¬(maxBytes + 1 ≤ 0) := by rw [Int64.le_iff_toInt_le]; omega
  have hdata : goLimitReadAll src (maxBytes + 1) = src.take (maxBytes.toInt + 1).toNat := by
    unfold goLimitReadAll; simp [hnotLe, hadd]
  have hlenEq : (src.take (maxBytes.toInt + 1).toNat).length =
      min (maxBytes.toInt + 1).toNat src.length := List.length_take
  refine ⟨?_, by rw [hdata]; omega⟩
  unfold postFixBoundedRead refBoundedRead; simp only [hlt, ↓reduceIte, hdata]
  by_cases hfit : (src.length : Int) ≤ maxBytes.toInt
  · have htake : src.take (maxBytes.toInt + 1).toNat = src := List.take_of_length_le (by omega)
    have hofInt : (Int64.ofInt src.length).toInt = (src.length : Int) :=
      int64_ofInt_exact (by omega) (by omega)
    have hnotGt : ¬(Int64.ofInt src.length > maxBytes) := by
      rw [gt_iff_lt, Int64.lt_iff_toInt_lt, hofInt]; omega
    simp only [hfit, htake, hnotGt, ↓reduceIte]
  · have hofInt : (Int64.ofInt (src.take (maxBytes.toInt + 1).toNat).length).toInt =
        ((src.take (maxBytes.toInt + 1).toNat).length : Int) :=
      int64_ofInt_exact (by omega) (by omega)
    have hgt : Int64.ofInt (src.take (maxBytes.toInt + 1).toNat).length > maxBytes := by
      rw [gt_iff_lt, Int64.lt_iff_toInt_lt, hofInt]; omega
    simp only [hfit, hgt, ↓reduceIte]

/-- Regime 3 (`maxBytes == MaxInt64`): exact for every Go-representable stream. -/
theorem boundedRead_at_maxint64 (src : List UInt8)
    (hfit : (src.length : Int) ≤ Int64.maxValue.toInt) :
    postFixBoundedRead src Int64.maxValue = refBoundedRead src Int64.maxValue := by
  have hmaxI := int64_max_toInt
  have hofInt : (Int64.ofInt src.length).toInt = (src.length : Int) :=
    int64_ofInt_exact (by omega) (by omega)
  have hnotGt : ¬(Int64.ofInt src.length > Int64.maxValue) := by
    rw [gt_iff_lt, Int64.lt_iff_toInt_lt, hofInt]; omega
  unfold postFixBoundedRead refBoundedRead; simp [hfit, hnotGt]

/-- Unified theorem across ALL signed `Int64` limits (`≤ 0`, `0 < · < MaxInt64`, `== MaxInt64`). -/
theorem boundedRead_exact_all_int64 (src : List UInt8) (maxBytes : Int64)
    (hgoLen : (src.length : Int) ≤ Int64.maxValue.toInt) :
    postFixBoundedRead src maxBytes = refBoundedRead src maxBytes := by
  by_cases hle : maxBytes ≤ 0
  · exact boundedRead_nonpositive src maxBytes hle
  · by_cases hlt : maxBytes < Int64.maxValue
    · have hpos : (0 : Int64) < maxBytes := by
        rw [Int64.lt_iff_toInt_lt]
        have hnotLe : ¬(maxBytes.toInt ≤ (0 : Int64).toInt) := by
          simpa [Int64.le_iff_toInt_le] using hle
        omega
      exact (boundedRead_positive_lt_max src maxBytes hpos hlt).1
    · have heq : maxBytes = Int64.maxValue := by
        apply Int64.toInt_inj.mp
        have hhi := (int64_toInt_bounds maxBytes).2
        have hnotLt : ¬(maxBytes.toInt < Int64.maxValue.toInt) := by
          simpa [Int64.lt_iff_toInt_lt] using hlt
        omega
      rw [heq]; exact boundedRead_at_maxint64 src hgoLen

theorem normalizedRead_exact_all_int64 (defaultMax : Int64) (src : List UInt8) (maxBytes : Int64)
    (hgoLen : (src.length : Int) ≤ Int64.maxValue.toInt) :
    postFixNormalizedRead defaultMax src maxBytes = refNormalizedRead defaultMax src maxBytes :=
  boundedRead_exact_all_int64 src (effectiveLimit defaultMax maxBytes) hgoLen

theorem postFixTarStreamLimit_exact (maxBytes slack : Int64)
    (hmax0 : (0 : Int64) ≤ maxBytes) (hslack0 : (0 : Int64) ≤ slack) :
    (postFixTarStreamLimit maxBytes slack).toInt =
      min (maxBytes.toInt + slack.toInt) Int64.maxValue.toInt := by
  have hmaxI := int64_max_toInt; have h0I := int64_zero_toInt
  have hm0 : 0 ≤ maxBytes.toInt := by have := Int64.le_iff_toInt_le.mp hmax0; omega
  have hs0 : 0 ≤ slack.toInt := by have := Int64.le_iff_toInt_le.mp hslack0; omega
  have hmHi := (int64_toInt_bounds maxBytes).2; have hsHi := (int64_toInt_bounds slack).2
  have hsub : (Int64.maxValue - slack).toInt = Int64.maxValue.toInt - slack.toInt :=
    int64_sub_exact (by omega) (by omega)
  unfold postFixTarStreamLimit
  by_cases hle : maxBytes ≤ Int64.maxValue - slack
  · have hleI : maxBytes.toInt ≤ Int64.maxValue.toInt - slack.toInt := by
      have := Int64.le_iff_toInt_le.mp hle; omega
    have hadd : (maxBytes + slack).toInt = maxBytes.toInt + slack.toInt :=
      int64_add_exact (by omega) (by omega)
    simp only [hle, ↓reduceIte, hadd]; omega
  · have hnot : ¬(maxBytes.toInt ≤ (Int64.maxValue - slack).toInt) := by
      simpa [Int64.le_iff_toInt_le] using hle
    simp only [hle, ↓reduceIte]; omega

theorem postFixTotalExceeds_exact (totalRead chunkLen maxTotal : Int64)
    (ht0 : (0 : Int64) ≤ totalRead) (htLe : totalRead ≤ maxTotal) :
    postFixTotalExceeds totalRead chunkLen maxTotal = true ↔
      totalRead.toInt + chunkLen.toInt > maxTotal.toInt := by
  have h0I := int64_zero_toInt; have hmaxI := int64_max_toInt
  have ht0I : 0 ≤ totalRead.toInt := by have := Int64.le_iff_toInt_le.mp ht0; omega
  have htLeI : totalRead.toInt ≤ maxTotal.toInt := Int64.le_iff_toInt_le.mp htLe
  have hmaxHi := (int64_toInt_bounds maxTotal).2
  have hsub : (maxTotal - totalRead).toInt = maxTotal.toInt - totalRead.toInt :=
    int64_sub_exact (by omega) (by omega)
  unfold postFixTotalExceeds; simp only [decide_eq_true_eq, gt_iff_lt, Int64.lt_iff_toInt_lt, hsub]; omega

end XOps.BoundedRead

/-! ### 6. Axiom Cleanliness Audit -/
#print axioms XOps.BoundedRead.counterexample_maxint64_wraps_to_minint64
#print axioms XOps.BoundedRead.counterexample_prefix_silent_zero_truncation
#print axioms XOps.BoundedRead.counterexample_prefix_normalized_silent_truncation
#print axioms XOps.BoundedRead.counterexample_prefix_tar_slack_loses_headroom
#print axioms XOps.BoundedRead.counterexample_prefix_total_add_overflow
#print axioms XOps.BoundedRead.prefix_maxint64_truncates_every_nonempty_stream
#print axioms XOps.BoundedRead.boundedRead_nonpositive
#print axioms XOps.BoundedRead.boundedRead_positive_lt_max
#print axioms XOps.BoundedRead.boundedRead_at_maxint64
#print axioms XOps.BoundedRead.boundedRead_exact_all_int64
#print axioms XOps.BoundedRead.normalizedRead_exact_all_int64
#print axioms XOps.BoundedRead.postFixTarStreamLimit_exact
#print axioms XOps.BoundedRead.postFixTotalExceeds_exact
