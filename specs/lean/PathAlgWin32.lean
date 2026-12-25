/-!
# PathAlgWin32: Win32/NT Namespace, UNC Loopback, ProtectedRule & ASCII Containment

Standalone Lean 4 formal falsification & soundness spec (pure stdlib) for
`core/domain/pathalg/{protected,protected_glob,protected_win32,winsftp}.go`,
`core/internal/sshnet/sftp/wire_path.go`, and
`core/osfs/internal/osfsutil/{physpath,socketpath}.go`,
`core/internal/sshnet/dial/keysigner/scoped_allowlist.go`, and `internal/host/pathwire/paths.go`.
-/

namespace PathAlgWin32

abbrev Seg := List Char
def sOf (s : String) : Seg := s.toList

/-! ## 1. Strict ASCII vs Unicode Case-Folding -/
def isASCIIUpper (c : Char) : Bool := 65 ≤ c.toNat && c.toNat ≤ 90
def isASCIILower (c : Char) : Bool := 97 ≤ c.toNat && c.toNat ≤ 122
def isASCIIAlpha (c : Char) : Bool := isASCIIUpper c || isASCIILower c
def toLowerASCIIChar (c : Char) : Char := if isASCIIUpper c then Char.ofNat (c.toNat + 32) else c
def toUpperASCIIChar (c : Char) : Char := if isASCIILower c then Char.ofNat (c.toNat - 32) else c
def toLowerASCII (s : Seg) : Seg := s.map toLowerASCIIChar
def eqFoldASCII (a b : Seg) : Bool := toLowerASCII a == toLowerASCII b
def hasPrefixFoldASCII (s pfx : Seg) : Bool := pfx.length ≤ s.length && eqFoldASCII (s.take pfx.length) pfx
def kelvinSign : Char := Char.ofNat 0x212A
def longS : Char := Char.ofNat 0x017F
def unicodeLower (s : Seg) : Seg := s.map fun c => if c == kelvinSign then 'k' else toLowerASCIIChar c
def unicodeEqualFold (a b : Seg) : Bool :=
  let f := fun c => if c == kelvinSign then 'k' else if c == longS then 's' else toLowerASCIIChar c
  a.map f == b.map f

/-! ## 2. Independent Win32 / NT / RFC-6761 / NTFS Reference Semantics -/
inductive Win32Target where | drive (drv : Char) (segs : List Seg) | unc (server share : Seg) (segs : List Seg) | device (segs : List Seg) deriving DecidableEq, Repr
def cutADS (s : Seg) : Seg := s.takeWhile (· != ':')
def trimR (p : Char → Bool) (s : Seg) : Seg := (s.reverse.dropWhile p).reverse
def stripDS (s : Seg) : Seg := trimR (fun c => c == '.' || c == ' ') s
def noADSSpace (s : Seg) : Seg := trimR (· == ' ') (cutADS s)
def normWin32Seg (s : Seg) : Seg := if noADSSpace s == sOf ".." then noADSSpace s else stripDS (noADSSpace s)
def normUNCServer (srv : Seg) : Seg := trimR (· == '.') (toLowerASCII srv)
def normUNCShare (sh : Seg) : Seg := toLowerASCII (stripDS (cutADS sh))
def isSuffix (sfx s : Seg) : Bool := sfx.length ≤ s.length && s.drop (s.length - sfx.length) == sfx
def isRefLoopbackHost (srv : Seg) : Bool :=
  let h := normUNCServer srv
  h == [] || h == sOf "localhost" || isSuffix (sOf ".localhost") h || h == sOf "127.0.0.1" || h == sOf "[::1]"
def adminShareDrive (sh : Seg) : Option Char := match normUNCShare sh with | [c, '$'] => if isASCIIAlpha c then some (toUpperASCIIChar c) else none | _ => none
def refPeelableNT (seg : Seg) : Bool :=
  seg == sOf "??" || eqFoldASCII seg (sOf "GLOBALROOT") || eqFoldASCII seg (sOf "GLOBAL") || eqFoldASCII seg (sOf "Global??") || eqFoldASCII seg (sOf "DosDevices")
def refDisallowedNT (seg : Seg) : Bool := refPeelableNT seg || eqFoldASCII seg (sOf "Device")
def refDisallowedWinSeg (seg : Seg) : Bool := seg == sOf "?" || refDisallowedNT seg || hasPrefixFoldASCII seg (sOf "Volume{")

inductive RawWin32Form where
  | deviceChain (seps : Nat) (kind : Seg) (ntChain : List Seg) (drv : Char) (segs : List Seg)
  | posixCollapseQ (ntChain : List Seg) (drv : Char) (segs : List Seg)
  | uncAdmin (srv sh : Seg) (segs : List Seg) | uncPlain (srv sh : Seg) (segs : List Seg)
  deriving DecidableEq, Repr

/-- Declarative OS/NT/SMB/NTFS reference semantics (independent of Go candidate pipeline). -/
inductive RefResolvesTo : RawWin32Form → Win32Target → Prop where
  | device_drive {seps kind chain drv segs} (hpfx : (seps ≥ 2 ∧ (kind = sOf "?" ∨ kind = sOf "." ∨ kind = sOf "??")) ∨ (seps = 1 ∧ kind = sOf "??"))
      (hchain : ∀ s ∈ chain, refPeelableNT s = true) (hdrv : isASCIIAlpha drv = true) : RefResolvesTo (.deviceChain seps kind chain drv segs) (.drive (toUpperASCIIChar drv) (segs.map normWin32Seg))
  | posix_collapse_q {chain drv segs} (hchain : ∀ s ∈ chain, refPeelableNT s = true) (hdrv : isASCIIAlpha drv = true) : RefResolvesTo (.posixCollapseQ chain drv segs) (.drive (toUpperASCIIChar drv) (segs.map normWin32Seg))
  | unc_loopback_admin {srv sh segs d} (hadmin : adminShareDrive sh = some d) (hloop : isRefLoopbackHost srv = true) : RefResolvesTo (.uncAdmin srv sh segs) (.drive d (segs.map normWin32Seg))
  | unc_plain {srv sh segs} (hsrv : normUNCServer srv ≠ []) (hsh : normUNCShare sh ≠ []) : RefResolvesTo (.uncPlain srv sh segs) (.unc (normUNCServer srv) (normUNCShare sh) (segs.map normWin32Seg))

/-! ## 3. Pre-Fix (`old*`) vs Post-Fix (`new*`) Go Pipeline Models -/
def oldPeelableNT (seg : Seg) : Bool := seg == sOf "??" || unicodeEqualFold seg (sOf "GLOBALROOT") || unicodeEqualFold seg (sOf "GLOBAL") || unicodeEqualFold seg (sOf "DosDevices")
def oldHasDevicePrefix (seps : Nat) (kind : Seg) : Bool := (seps == 2 && (kind == sOf "?" || kind == sOf ".")) || (seps == 1 && kind == sOf "??")
def newHasDevicePrefix (seps : Nat) (kind : Seg) : Bool := (seps ≥ 2 && (kind == sOf "?" || kind == sOf "." || kind == sOf "??")) || (seps == 1 && kind == sOf "??")
def peelLoop (isPeelable : Seg → Bool) (drv : Char) (segs : List Seg) : List Seg → Win32Target
  | [] => if isASCIIAlpha drv then .drive (toUpperASCIIChar drv) (segs.map normWin32Seg) else .device ([drv, ':'] :: segs)
  | s :: rest => if isPeelable s then peelLoop isPeelable drv segs rest else .device (s :: rest ++ [drv, ':'] :: segs)

def oldExtractCandidates : RawWin32Form → List Win32Target
  | .deviceChain seps kind chain drv segs =>
    if oldHasDevicePrefix seps kind then [peelLoop oldPeelableNT drv segs chain]
    else if seps == 2 then [.unc (toLowerASCII kind) (toLowerASCII [drv, ':']) (segs.map normWin32Seg)] else []
  | .posixCollapseQ _ _ _ => []
  | .uncAdmin srv sh segs => let sLow := unicodeLower srv; let shLow := unicodeLower sh; let base := Win32Target.unc sLow shLow (segs.map normWin32Seg)
    match shLow with | [c, '$'] => let tr := trimR (· == '.') sLow; if isASCIIAlpha c && (tr == [] || tr == sOf "localhost" || tr == sOf "127.0.0.1" || tr == sOf "[::1]") then [base, .drive (toUpperASCIIChar c) (segs.map normWin32Seg)] else [base] | _ => [base]
  | .uncPlain srv sh segs => [.unc (unicodeLower srv) (unicodeLower sh) (segs.map normWin32Seg)]

def appendLoopbackAdmin (srv sh : Seg) (segs : List Seg) (cands : List Win32Target) : List Win32Target := match sh with
  | [c, '$'] => if isASCIIAlpha c && isRefLoopbackHost srv then cands ++ [.drive (toUpperASCIIChar c) segs] else cands | _ => cands

def newExtractCandidates : RawWin32Form → List Win32Target
  | .deviceChain seps kind chain drv segs => if newHasDevicePrefix seps kind then [peelLoop refPeelableNT drv segs chain] else []
  | .posixCollapseQ chain drv segs => [peelLoop refPeelableNT drv segs chain]
  | .uncAdmin srv sh segs => let ns := normUNCServer srv; let nsh := normUNCShare sh; let nsegs := segs.map normWin32Seg; appendLoopbackAdmin ns nsh nsegs [.unc ns nsh nsegs]
  | .uncPlain srv sh segs => let ns := normUNCServer srv; let nsh := normUNCShare sh; if ns != [] && nsh != [] then [.unc ns nsh (segs.map normWin32Seg)] else []

inductive RuleNS where | universal | posix | winDrive (d : Char) | winUNC (srv sh : Seg) | winDevice deriving DecidableEq, Repr
structure ParsedRule where
  ns : RuleNS
  segs : List Seg
  deriving DecidableEq, Repr
inductive RawRuleInput where
  | universal (segs : List Seg) | posix (segs : List Seg) | winDrive (d : Char) (segs : List Seg)
  | winUNC (srv sh : Seg) (segs : List Seg) | winDevice (segs : List Seg)
  deriving DecidableEq, Repr

def cleanAbsStack (acc : List Seg) : List Seg → List Seg
  | [] => acc.reverse | s :: tl => if s == [] || s == sOf "." then cleanAbsStack acc tl else if s == sOf ".." then cleanAbsStack acc.tail tl else cleanAbsStack (s :: acc) tl
def joinSlash : List Seg → Seg | [] => [] | [s] => s | s :: tl => s ++ ('/' :: joinSlash tl)
def formatRule (r : ParsedRule) : Seg := match r.ns with
  | .universal => joinSlash r.segs | .posix => '/' :: joinSlash r.segs | .winDrive d => d :: ':' :: '/' :: joinSlash r.segs
  | .winUNC srv sh => if joinSlash r.segs == [] then '/' :: '/' :: srv ++ ('/' :: sh) else '/' :: '/' :: srv ++ ('/' :: sh ++ ('/' :: joinSlash r.segs))
  | .winDevice => '/' :: '/' :: '.' :: '/' :: joinSlash r.segs

def oldParseRule : RawRuleInput → Option ParsedRule
  | .universal (s :: tl) => if s == sOf "**" then some ⟨.universal, cleanAbsStack [] (s :: tl)⟩ else none
  | .universal [] => none | .posix segs => some ⟨.posix, cleanAbsStack [] segs⟩
  | .winDrive d segs => if isASCIIAlpha d then some ⟨.winDrive (toUpperASCIIChar d), cleanAbsStack [] segs⟩ else none
  | .winUNC srv sh segs => if srv != [] && sh != [] then some ⟨.winUNC (unicodeLower srv) (unicodeLower sh), cleanAbsStack [] segs⟩ else none
  | .winDevice segs => let c := cleanAbsStack [] segs; if c != [] then some ⟨.winDevice, c⟩ else none

def cleanMap (step : Seg → Option (Option Seg)) : List Seg → Option (List Seg)
  | [] => some [] | s :: tl => match step s with | none => none | some none => cleanMap step tl | some (some y) => (cleanMap step tl).map (y :: ·)
def stepNoDotDot (s : Seg) : Option (Option Seg) := if s == sOf ".." then none else if s == [] || s == sOf "." then some none else some (some s)
def stepWin32Seg (s : Seg) : Option (Option Seg) :=
  if noADSSpace s == sOf ".." then none
  else if noADSSpace s == [] || noADSSpace s == sOf "." || stripDS (noADSSpace s) == [] then some none
  else some (some (stripDS (noADSSpace s)))
def collapseDS : List Seg → List Seg
  | [] => [] | [s] => [s] | s1 :: s2 :: tl => if s1 == sOf "**" && s2 == sOf "**" then collapseDS (s2 :: tl) else s1 :: collapseDS (s2 :: tl)
def validUNCServer (srv : Seg) : Bool := srv != [] && srv != sOf "?" && srv != sOf "??" && !(match srv with | [c, ':'] => isASCIIAlpha c | _ => false)

def newParseRule : RawRuleInput → Option ParsedRule
  | .universal (s :: tl) => if s == sOf "**" then (cleanMap stepNoDotDot (s :: tl)).map (⟨.universal, collapseDS ·⟩) else none
  | .universal [] => none | .posix segs => (cleanMap stepNoDotDot segs).map (⟨.posix, collapseDS ·⟩)
  | .winDrive d segs => if isASCIIAlpha d then (cleanMap stepWin32Seg segs).map (⟨.winDrive (toUpperASCIIChar d), collapseDS ·⟩) else none
  | .winUNC srv sh segs => if validUNCServer (normUNCServer srv) && normUNCShare sh != [] then (cleanMap stepWin32Seg segs).map (⟨.winUNC (normUNCServer srv) (normUNCShare sh), collapseDS ·⟩) else none
  | .winDevice segs => match cleanMap stepWin32Seg segs with | some cs => if collapseDS cs != [] then some ⟨.winDevice, collapseDS cs⟩ else none | none => none

def toCanonicalInput (r : ParsedRule) : RawRuleInput := match r.ns with
  | .universal => .universal r.segs | .posix => .posix r.segs | .winDrive d => .winDrive d r.segs | .winUNC srv sh => .winUNC srv sh r.segs | .winDevice => .winDevice r.segs
def newHasDisallowedSFTPLeading : List Seg → Bool
  | [] => false | s :: tl => if s == [] || s == sOf "." || s == sOf ".." then newHasDisallowedSFTPLeading tl else refDisallowedWinSeg s
def newHasDisallowedSFTPSymlink (seps : Nat) (seg : Seg) : Bool := seps ≥ 2 || hasPrefixFoldASCII seg (sOf "Volume{") || (seps == 1 && refDisallowedWinSeg seg)
def newIsUnmappableWin32Link (seps : Nat) (seg : Seg) : Bool :=
  (seps == 0 && seg == []) || (seps ≥ 2 && (seg == sOf "?" || seg == sOf "." || seg == sOf "??")) || (seps ≤ 1 && refDisallowedWinSeg seg)

structure RemoteWirePath where
  hasDriveSyntax : Bool
  hasBackslashOrColon : Bool
  segs : List Seg
  deriving DecidableEq, Repr
def newNeedsWinNSCheck (p : RemoteWirePath) : Bool := p.hasDriveSyntax || p.hasBackslashOrColon || newHasDisallowedSFTPLeading p.segs
def newValidateWinSFTPCaller (p : RemoteWirePath) : Bool := !p.hasBackslashOrColon && !newHasDisallowedSFTPLeading p.segs
def oldIsContainedCI (target root : List Seg) : Bool := root.length ≤ target.length && (target.take root.length).map unicodeLower == root.map unicodeLower
def newIsContainedCI (target root : List Seg) : Bool := root.length ≤ target.length && (target.take root.length).map toLowerASCII == root.map toLowerASCII
def newEqualConfineSeg (a b : Seg) (isWin : Bool) : Bool := if isWin then eqFoldASCII a b else a == b

/-! ## 4. Pre-Fix Falsification Counterexamples -/
theorem globalqq_bypass :
    let r1 := RawWin32Form.deviceChain 2 (sOf "?") [sOf "Global??"] 'C' [sOf "Windows", sOf "win.ini"]
    let r2 := RawWin32Form.deviceChain 2 (sOf "?") [sOf "GLOBALROOT", sOf "Global??"] 'C' [sOf "Windows", sOf "win.ini"]
    let w := Win32Target.drive 'C' [sOf "Windows", sOf "win.ini"]
    RefResolvesTo r1 w ∧ w ∉ oldExtractCandidates r1 ∧ w ∈ newExtractCandidates r1 ∧ RefResolvesTo r2 w ∧ w ∉ oldExtractCandidates r2 ∧ w ∈ newExtractCandidates r2 :=
  ⟨.device_drive (Or.inl ⟨by omega, Or.inl rfl⟩) (by decide) (by decide), by decide, by decide, .device_drive (Or.inl ⟨by omega, Or.inl rfl⟩) (by decide) (by decide), by decide, by decide⟩
theorem double_slash_qq_bypass :
    let raw := RawWin32Form.deviceChain 2 (sOf "??") [] 'C' [sOf "Windows", sOf "win.ini"]; let w := Win32Target.drive 'C' [sOf "Windows", sOf "win.ini"]
    RefResolvesTo raw w ∧ oldExtractCandidates raw = [.unc (sOf "??") (sOf "c:") [sOf "Windows", sOf "win.ini"]] ∧ w ∉ oldExtractCandidates raw ∧ w ∈ newExtractCandidates raw :=
  ⟨.device_drive (Or.inl ⟨by omega, Or.inr (Or.inr rfl)⟩) (by decide) (by decide), by decide, by decide, by decide⟩
theorem triple_slash_bypass :
    let r3 := RawWin32Form.deviceChain 3 (sOf "?") [] 'C' [sOf "Windows", sOf "win.ini"]; let rc := RawWin32Form.posixCollapseQ [] 'C' [sOf "Windows", sOf "win.ini"]; let w := Win32Target.drive 'C' [sOf "Windows", sOf "win.ini"]
    RefResolvesTo r3 w ∧ oldExtractCandidates r3 = [] ∧ w ∈ newExtractCandidates r3 ∧ RefResolvesTo rc w ∧ oldExtractCandidates rc = [] ∧ w ∈ newExtractCandidates rc :=
  ⟨.device_drive (Or.inl ⟨by omega, Or.inl rfl⟩) (by decide) (by decide), by decide, by decide, .posix_collapse_q (by decide) (by decide), by decide, by decide⟩
theorem unc_share_ads_bypass :
    let ads := RawWin32Form.uncAdmin (sOf "127.0.0.1") (sOf "C$:$DATA") [sOf "Windows", sOf "win.ini"]; let spc := RawWin32Form.uncAdmin (sOf "127.0.0.1") (sOf "C$ ") [sOf "Windows", sOf "win.ini"]
    let sub := RawWin32Form.uncAdmin (sOf "a.localhost") (sOf "C$") [sOf "Windows", sOf "win.ini"]; let fqdn := RawWin32Form.uncPlain (sOf "filesrv.") (sOf "secrets") [sOf "prod.key"]
    let wW := Win32Target.drive 'C' [sOf "Windows", sOf "win.ini"]; let wU := Win32Target.unc (sOf "filesrv") (sOf "secrets") [sOf "prod.key"]
    RefResolvesTo ads wW ∧ wW ∉ oldExtractCandidates ads ∧ wW ∈ newExtractCandidates ads ∧ RefResolvesTo spc wW ∧ wW ∉ oldExtractCandidates spc ∧ wW ∈ newExtractCandidates spc ∧
    RefResolvesTo sub wW ∧ wW ∉ oldExtractCandidates sub ∧ wW ∈ newExtractCandidates sub ∧ RefResolvesTo fqdn wU ∧ wU ∉ oldExtractCandidates fqdn ∧ wU ∈ newExtractCandidates fqdn :=
  ⟨.unc_loopback_admin (by decide) (by decide), by decide, by decide, .unc_loopback_admin (by decide) (by decide), by decide, by decide,
   .unc_loopback_admin (by decide) (by decide), by decide, by decide, .unc_plain (by decide) (by decide), by decide, by decide⟩
theorem doublestar_dotdot_invalid_hit :
    let dd := RawRuleInput.universal [sOf "**", sOf ".."]; let ddEtc := RawRuleInput.universal [sOf "**", sOf "..", sOf "etc"]
    (∃ r, oldParseRule dd = some r ∧ formatRule r = []) ∧ newParseRule dd = none ∧ (∃ r, oldParseRule ddEtc = some r ∧ formatRule r = sOf "etc") ∧ newParseRule ddEtc = none := by decide
theorem kelvin_containment_escape :
    let target := [sOf "C:", [kelvinSign], sOf "evil"]; let root := [sOf "C:", sOf "k"]
    oldIsContainedCI target root = true ∧ newIsContainedCI target root = false := by decide

/-! ## 5. Universal Post-Fix Soundness & Parity Proofs (0 `sorry`) -/
private theorem toNat_ofNat_lt (n : Nat) (h : n < 128) : (Char.ofNat n).toNat = n := by
  have hv : Nat.isValidChar n := Or.inl (by omega); simp [Char.ofNat, Char.ofNatAux, Char.toNat, hv]
private theorem lowerC_idem (c : Char) : toLowerASCIIChar (toLowerASCIIChar c) = toLowerASCIIChar c := by
  unfold toLowerASCIIChar isASCIIUpper; by_cases h : (65 ≤ c.toNat && c.toNat ≤ 90) = true
  · have ⟨_, _⟩ : 65 ≤ c.toNat ∧ c.toNat ≤ 90 := by simpa using h
    have hn := toNat_ofNat_lt (c.toNat + 32) (by omega)
    simp [h, show (65 ≤ (Char.ofNat (c.toNat + 32)).toNat && (Char.ofNat (c.toNat + 32)).toNat ≤ 90) = false by simp [hn]; omega]
  · simp [h]
private theorem lowerC_punct (c p : Char) (hp : p.toNat < 65) : (toLowerASCIIChar c == p) = (c == p) := by
  unfold toLowerASCIIChar isASCIIUpper; by_cases h : (65 ≤ c.toNat && c.toNat ≤ 90) = true
  · have ⟨_, _⟩ : 65 ≤ c.toNat ∧ c.toNat ≤ 90 := by simpa using h
    have hn := toNat_ofNat_lt (c.toNat + 32) (by omega)
    simp [h, show (Char.ofNat (c.toNat + 32) == p) = false by simp; intro he; have := congrArg Char.toNat he; omega,
              show (c == p) = false by simp; intro he; subst he; omega]
  · simp [h]
private theorem dropWhile_idem (p : Char → Bool) (l : Seg) : (l.dropWhile p).dropWhile p = l.dropWhile p := by
  induction l with | nil => rfl | cons c tl ih => by_cases h : p c = true <;> simp [h, ih]
private theorem trimR_map_lower (p : Char → Bool) (hp : ∀ c, p (toLowerASCIIChar c) = p c) (cs : Seg) :
    toLowerASCII (trimR p cs) = trimR p (toLowerASCII cs) := by
  have hm : ∀ l : Seg, (l.dropWhile p).map toLowerASCIIChar = (l.map toLowerASCIIChar).dropWhile p := fun l => by
    induction l with | nil => rfl | cons c tl ih => by_cases h : p c = true <;> simp [h, hp, ih]
  simp only [toLowerASCII, trimR]; rw [List.map_reverse, hm, ← List.map_reverse]
private theorem mem_dropWhile_sub {p : Char → Bool} {l : Seg} {x : Char} (h : x ∈ l.dropWhile p) : x ∈ l := by
  induction l with | nil => exact h | cons c tl ih =>
    by_cases hp : p c = true; · simp [hp] at h; exact List.mem_cons_of_mem c (ih h)
    · simp only [List.dropWhile_cons, hp] at h; exact h
private theorem takeWhile_all {p : Char → Bool} {l : Seg} (h : ∀ x ∈ l, p x = true) : l.takeWhile p = l := by
  induction l with | nil => rfl | cons c tl ih => simp [h c List.mem_cons_self, ih (fun x hx => h x (List.mem_cons_of_mem c hx))]
private theorem mem_takeWhile_p {p : Char → Bool} {l : Seg} {x : Char} (h : x ∈ l.takeWhile p) : p x = true := by
  induction l with | nil => cases h | cons c tl ih =>
    by_cases hp : p c = true; · simp [hp] at h; rcases h with rfl | hm; exact hp; exact ih hm
    · simp [hp] at h
private theorem normUNCServer_idem (s : Seg) : normUNCServer (normUNCServer s) = normUNCServer s := by
  unfold normUNCServer; rw [trimR_map_lower (· == '.') (fun c => lowerC_punct c '.' (by decide))]
  simp only [toLowerASCII, List.map_map, trimR, List.reverse_reverse, dropWhile_idem, show toLowerASCIIChar ∘ toLowerASCIIChar = toLowerASCIIChar from funext lowerC_idem]
private theorem normUNCShare_idem (s : Seg) : normUNCShare (normUNCShare s) = normUNCShare s := by
  have hnc : cutADS (normUNCShare s) = normUNCShare s := takeWhile_all fun c hc => by
    simp only [normUNCShare, toLowerASCII, List.mem_map] at hc; rcases hc with ⟨x, hx, rfl⟩
    have hx1 : x ∈ cutADS s := by simp only [stripDS, trimR, List.mem_reverse] at hx; exact List.mem_reverse.mp (mem_dropWhile_sub hx)
    have hne : (x == ':') = false := by have := @mem_takeWhile_p (· != ':') s x hx1; simpa using this
    have hp := lowerC_punct x ':' (by decide); rw [hne] at hp; simpa using hp
  have hc := trimR_map_lower (fun c => c == '.' || c == ' ') (fun c => by rw [lowerC_punct c '.' (by decide), lowerC_punct c ' ' (by decide)])
  change toLowerASCII (stripDS (cutADS (normUNCShare s))) = normUNCShare s
  rw [hnc]; unfold normUNCShare stripDS; rw [← hc]
  simp only [trimR, List.reverse_reverse, dropWhile_idem, toLowerASCII, List.map_map, show toLowerASCIIChar ∘ toLowerASCIIChar = toLowerASCIIChar from funext lowerC_idem]

private theorem peelLoop_complete (drv : Char) (segs : List Seg) (chain : List Seg)
    (hchain : ∀ s ∈ chain, refPeelableNT s = true) (hdrv : isASCIIAlpha drv = true) :
    peelLoop refPeelableNT drv segs chain = .drive (toUpperASCIIChar drv) (segs.map normWin32Seg) := by
  induction chain with | nil => simp [peelLoop, hdrv] | cons s tl ih =>
    simp [peelLoop, hchain s List.mem_cons_self, ih (fun x hx => hchain x (List.mem_cons_of_mem s hx))]

theorem win32_alias_closure :
    ∀ (raw : RawWin32Form) (t : Win32Target), RefResolvesTo raw t → t ∈ newExtractCandidates raw := by
  intro raw t h; cases h with
  | @device_drive seps kind chain drv segs hpfx hchain hdrv =>
    have hp : newHasDevicePrefix seps kind = true := by rcases hpfx with ⟨h1, h2 | h2 | h2⟩ | ⟨h1, h2⟩ <;> simp [newHasDevicePrefix, h1, h2]
    simp [newExtractCandidates, hp, peelLoop_complete drv segs chain hchain hdrv]
  | @posix_collapse_q chain drv segs hchain hdrv => simp [newExtractCandidates, peelLoop_complete drv segs chain hchain hdrv]
  | @unc_loopback_admin srv sh segs d hadmin hloop =>
    simp only [newExtractCandidates, appendLoopbackAdmin]; unfold adminShareDrive at hadmin
    cases hsh : normUNCShare sh with | nil => simp [hsh] at hadmin | cons c1 r1 => cases r1 with | nil => simp [hsh] at hadmin | cons c2 r2 => cases r2 with
      | cons _ _ => simp [hsh] at hadmin | nil =>
        by_cases hd : c2 = '$'
        · subst hd; simp only [hsh] at hadmin; by_cases ha : isASCIIAlpha c1 = true
          · simp only [ha, ↓reduceIte, Option.some.injEq] at hadmin; subst hadmin
            have hli : isRefLoopbackHost (normUNCServer srv) = true := by unfold isRefLoopbackHost; rw [normUNCServer_idem]; exact hloop
            simp [ha, hli]
          · simp [ha] at hadmin
        · simp [hsh, hd] at hadmin
  | unc_plain hsrv hsh => simp [newExtractCandidates, hsrv, hsh]

theorem nt_namespace_parity :
    (∀ seg, refPeelableNT seg = true → refDisallowedNT seg = true) ∧
    (∀ seg, refDisallowedWinSeg seg = true →
      newHasDisallowedSFTPLeading [seg] = true ∧ newHasDisallowedSFTPLeading [sOf "..", seg] = true ∧
      newHasDisallowedSFTPSymlink 1 seg = true ∧ newIsUnmappableWin32Link 0 seg = true ∧ newIsUnmappableWin32Link 1 seg = true) ∧
    (∀ (p : RemoteWirePath), newValidateWinSFTPCaller p = false → newNeedsWinNSCheck p = true) := by
  refine ⟨fun _ h => by simp [refDisallowedNT, h], ?_, ?_⟩
  · intro seg h
    have h0 : seg ≠ [] := fun he => by subst he; revert h; decide
    have h1 : seg ≠ ['.'] := fun he => by subst he; revert h; decide
    have h2 : seg ≠ ['.', '.'] := fun he => by subst he; revert h; decide
    exact ⟨by simp [newHasDisallowedSFTPLeading, sOf, h0, h1, h2, h], by simp [newHasDisallowedSFTPLeading, sOf, h0, h1, h2, h],
           by simp [newHasDisallowedSFTPSymlink, h], by simp [newIsUnmappableWin32Link, h], by simp [newIsUnmappableWin32Link, h]⟩
  · intro p hv; simp only [newValidateWinSFTPCaller, newNeedsWinNSCheck] at hv ⊢
    cases hb : p.hasBackslashOrColon <;> cases hd : newHasDisallowedSFTPLeading p.segs <;> simp_all

private theorem collapse_cons (a : Seg) (tl : List Seg) : ∃ ctl, collapseDS (a :: tl) = a :: ctl := by
  induction tl generalizing a with | nil => exact ⟨[], rfl⟩ | cons d dtl ih =>
    by_cases h : (a == sOf "**" && d == sOf "**") = true
    · simp only [collapseDS, h, ↓reduceIte]; rcases ih d with ⟨ctl, hc⟩
      have ⟨h1, h2⟩ : a = sOf "**" ∧ d = sOf "**" := by simpa using h
      exact ⟨ctl, by rw [hc, h2, h1]⟩
    · exact ⟨collapseDS (d :: dtl), by simp [collapseDS, h]⟩
private theorem collapse_idem (xs : List Seg) : collapseDS (collapseDS xs) = collapseDS xs := by
  induction xs with | nil => rfl | cons a rest ih => cases rest with | nil => rfl | cons b tl =>
    by_cases h : (a == sOf "**" && b == sOf "**") = true
    · simp [collapseDS, h]; exact ih
    · rcases collapse_cons b tl with ⟨ctl, hcb⟩; simp only [collapseDS, h]; rw [hcb] at ih ⊢; simp [collapseDS, h]; exact ih
private theorem collapse_mem {x : Seg} {xs : List Seg} (h : x ∈ collapseDS xs) : x ∈ xs := by
  induction xs with | nil => exact h | cons a rest ih => cases rest with | nil => exact h | cons b tl =>
    by_cases hds : (a == sOf "**" && b == sOf "**") = true
    · simp [collapseDS, hds] at h; exact List.mem_cons_of_mem a (ih h)
    · simp [collapseDS, hds] at h; rcases h with rfl | hm; exact List.mem_cons_self; exact List.mem_cons_of_mem a (ih hm)
private theorem cleanMap_idem {step : Seg → Option (Option Seg)} (hs : ∀ x y, step x = some (some y) → step y = some (some y))
    {xs cs : List Seg} (h : cleanMap step xs = some cs) : cleanMap step (collapseDS cs) = some (collapseDS cs) := by
  have hmem : ∀ s ∈ cs, step s = some (some s) := by
    induction xs generalizing cs with | nil => simp [cleanMap] at h; subst h; intro _ hm; cases hm | cons x rest ih =>
      simp only [cleanMap] at h; cases hx : step x with | none => simp [hx] at h | some o => cases o with
        | none => simp [hx] at h; exact ih h
        | some y => simp [hx] at h; rcases h with ⟨cs', hr, rfl⟩; intro s hm; cases hm with | head => exact hs x y hx | tail _ hm' => exact ih hr s hm'
  have hof : ∀ l : List Seg, (∀ s ∈ l, step s = some (some s)) → cleanMap step l = some l := fun l => by
    induction l with | nil => intro _; rfl | cons s tl ih => intro hl; simp [cleanMap, hl s List.mem_cons_self, ih (fun z hz => hl z (List.mem_cons_of_mem s hz))]
  exact hof _ (fun s hs' => hmem s (collapse_mem hs'))
private theorem stepNoDotDot_idem (x y : Seg) (h : stepNoDotDot x = some (some y)) : stepNoDotDot y = some (some y) := by
  simp only [stepNoDotDot] at h; split at h; · cases h
  split at h; · cases h
  cases h; simp_all [stepNoDotDot]
private theorem stepWin32Seg_idem (x y : Seg) (h : stepWin32Seg x = some (some y)) : stepWin32Seg y = some (some y) := by
  simp only [stepWin32Seg] at h; split at h; · cases h
  split at h; · cases h
  rename_i _ hneOr; cases h
  have hne1 : stripDS (noADSSpace x) ≠ [] := by simp only [Bool.or_eq_true, beq_iff_eq, not_or] at hneOr; exact hneOr.2
  have hnc : cutADS (stripDS (noADSSpace x)) = stripDS (noADSSpace x) := takeWhile_all fun c hc => by
    simp only [stripDS, noADSSpace, trimR, List.mem_reverse] at hc
    have h1 : c ∈ (noADSSpace x).reverse := mem_dropWhile_sub hc
    have h2 : c ∈ (cutADS x).reverse := mem_dropWhile_sub (by simpa [noADSSpace, trimR] using h1)
    exact @mem_takeWhile_p (· != ':') x c (List.mem_reverse.mp h2)
  have hsp : trimR (· == ' ') (stripDS (noADSSpace x)) = stripDS (noADSSpace x) := by
    simp only [stripDS, trimR, List.reverse_reverse]; congr 1; generalize (noADSSpace x).reverse = l
    induction l with | nil => rfl | cons c tl ih => cases h1 : (c == '.') <;> cases h2 : (c == ' ') <;> simp_all
  have hid : stripDS (stripDS (noADSSpace x)) = stripDS (noADSSpace x) := by simp [stripDS, trimR, dropWhile_idem]
  have hna : noADSSpace (stripDS (noADSSpace x)) = stripDS (noADSSpace x) := by
    change trimR (· == ' ') (cutADS (stripDS (noADSSpace x))) = stripDS (noADSSpace x); rw [hnc, hsp]
  have hne2 : stripDS (noADSSpace x) ≠ sOf "." := fun he => hne1 (hid ▸ by rw [he]; decide)
  have hne3 : stripDS (noADSSpace x) ≠ sOf ".." := fun he => hne1 (hid ▸ by rw [he]; decide)
  simp [stepWin32Seg, hna, hid, hne1, hne2, hne3]
private theorem upperC_alpha (d : Char) (h : isASCIIAlpha d = true) :
    isASCIIAlpha (toUpperASCIIChar d) = true ∧ toUpperASCIIChar (toUpperASCIIChar d) = toUpperASCIIChar d := by
  unfold isASCIIAlpha isASCIIUpper isASCIILower at h; unfold toUpperASCIIChar isASCIIAlpha isASCIIUpper isASCIILower
  by_cases hl : (97 ≤ d.toNat && d.toNat ≤ 122) = true
  · have ⟨_, _⟩ : 97 ≤ d.toNat ∧ d.toNat ≤ 122 := by simpa using hl
    have hn := toNat_ofNat_lt (d.toNat - 32) (by omega)
    simp [hl, show (65 ≤ (Char.ofNat (d.toNat - 32)).toNat && (Char.ofNat (d.toNat - 32)).toNat ≤ 90) = true by simp [hn]; omega,
              show (97 ≤ (Char.ofNat (d.toNat - 32)).toNat && (Char.ofNat (d.toNat - 32)).toNat ≤ 122) = false by simp [hn]; omega]
  · simp [hl] at h ⊢; exact h

theorem protected_rule_canonical_roundtrip :
    (∀ (raw : RawRuleInput) (r : ParsedRule),
      newParseRule raw = some r → formatRule r ≠ [] ∧ newParseRule (toCanonicalInput r) = some r) ∧
    (newParseRule (.winDrive 'C' [sOf "Windows.", sOf "**"]) = newParseRule (.winDrive 'C' [sOf "Windows", sOf "**"])) := by
  refine ⟨?_, by decide⟩
  intro raw r h; cases raw with
  | universal segs =>
    cases segs with | nil => cases h | cons s rest =>
      simp only [newParseRule] at h
      by_cases hs : s = sOf "**"
      · subst hs; simp only [beq_self_eq_true, ↓reduceIte] at h
        cases hc : cleanMap stepNoDotDot (sOf "**" :: rest) with | none => rw [hc] at h; cases h | some cs =>
          rw [hc] at h; simp only [Option.map_some, Option.some.injEq] at h; subst h
          have ⟨tl, hcs⟩ : ∃ tl, cs = sOf "**" :: tl := by
            have hst : stepNoDotDot (sOf "**") = some (some (sOf "**")) := by decide
            simp only [cleanMap, hst] at hc; rcases Option.map_eq_some_iff.mp hc with ⟨tl, _, heq⟩; exact ⟨tl, heq.symm⟩
          subst hcs; rcases collapse_cons (sOf "**") tl with ⟨tl', hct⟩
          exact ⟨by simp only [formatRule, hct]; cases tl' <;> simp [joinSlash, sOf],
                 by simp only [toCanonicalInput, newParseRule]; rw [hct]; simp only [beq_self_eq_true, ↓reduceIte]; rw [← hct, cleanMap_idem stepNoDotDot_idem hc, Option.map_some, collapse_idem]⟩
      · simp [hs] at h
  | posix segs => simp only [newParseRule] at h; cases hc : cleanMap stepNoDotDot segs with
    | none => rw [hc] at h; cases h | some cs => rw [hc] at h; simp only [Option.map_some, Option.some.injEq] at h; subst h; exact ⟨by simp [formatRule], by simp [toCanonicalInput, newParseRule, cleanMap_idem stepNoDotDot_idem hc, collapse_idem]⟩
  | winDrive d segs =>
    simp only [newParseRule] at h; by_cases ha : isASCIIAlpha d = true
    · simp only [ha, ↓reduceIte] at h; cases hc : cleanMap stepWin32Seg segs with
      | none => rw [hc] at h; cases h | some cs => rw [hc] at h; simp only [Option.map_some, Option.some.injEq] at h; subst h; have hda := upperC_alpha d ha; exact ⟨by simp [formatRule], by simp [toCanonicalInput, newParseRule, hda.1, hda.2, cleanMap_idem stepWin32Seg_idem hc, collapse_idem]⟩
    · simp [ha] at h
  | winUNC srv sh segs =>
    simp only [newParseRule] at h; by_cases hv : (validUNCServer (normUNCServer srv) && (normUNCShare sh != [])) = true
    · simp only [hv, ↓reduceIte] at h; cases hc : cleanMap stepWin32Seg segs with
      | none => rw [hc] at h; cases h | some cs => rw [hc] at h; simp only [Option.map_some, Option.some.injEq] at h; subst h; exact ⟨by simp only [formatRule]; split <;> simp, by simp [toCanonicalInput, newParseRule, normUNCServer_idem, normUNCShare_idem, hv, cleanMap_idem stepWin32Seg_idem hc, collapse_idem]⟩
    · simp [hv] at h
  | winDevice segs =>
    simp only [newParseRule] at h; cases hc : cleanMap stepWin32Seg segs with
    | none => rw [hc] at h; cases h | some cs =>
      rw [hc] at h; by_cases hne : (collapseDS cs != []) = true
      · simp only [hne, ↓reduceIte, Option.some.injEq] at h; subst h; exact ⟨by simp [formatRule], by simp [toCanonicalInput, newParseRule, cleanMap_idem stepWin32Seg_idem hc, collapse_idem, hne]⟩
      · simp [hne] at h

theorem ascii_containment_sound :
    (∀ (c : Char), c.toNat ≥ 128 → toLowerASCIIChar c = c) ∧
    (∀ (target root : List Seg), newIsContainedCI target root = true →
      ∃ (hlen : root.length ≤ target.length),
        ∀ (i : Nat) (hi : i < root.length), eqFoldASCII (target[i]'(Nat.lt_of_lt_of_le hi hlen)) root[i] = true) ∧
    (newEqualConfineSeg [kelvinSign] (sOf "k") true = false ∧ newEqualConfineSeg [longS] (sOf "s") true = false) := by
  refine ⟨?_, ?_, by decide⟩
  · intro c hnon; unfold toLowerASCIIChar isASCIIUpper; simp [show (65 ≤ c.toNat && c.toNat ≤ 90) = false by simp; omega]
  · intro target root h; simp only [newIsContainedCI, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
    rcases h with ⟨hlen, hmap⟩; refine ⟨hlen, fun i hi => ?_⟩
    have hlt : i < (target.take root.length).length := by simp [List.length_take]; omega
    have heq := congrArg (fun l => l[i]?) hmap
    simp only [List.getElem?_map, List.getElem?_eq_getElem hlt, List.getElem?_eq_getElem hi, List.getElem_take, Option.map_some, Option.some.injEq] at heq
    simp [eqFoldASCII, heq]

#print axioms globalqq_bypass
#print axioms double_slash_qq_bypass
#print axioms triple_slash_bypass
#print axioms unc_share_ads_bypass
#print axioms doublestar_dotdot_invalid_hit
#print axioms kelvin_containment_escape
#print axioms win32_alias_closure
#print axioms nt_namespace_parity
#print axioms protected_rule_canonical_roundtrip
#print axioms ascii_containment_sound
end PathAlgWin32
