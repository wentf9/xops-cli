package vetssa

import (
	"go/types"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
)

type EnterStatus uint8

const (
	EnterOK EnterStatus = iota
	EnterSkip
	EnterDepthExceeded
)

type AuditKey struct {
	Fn         *ssa.Function
	ParamMask  uint64
	SecretMask uint64
	FreeMask   uint64
	TopLevel   bool
	ExtraSig   string
}

func MakeAuditKey(fn *ssa.Function, seedParams, secretParams map[int]bool, captured map[ssa.Value]ScopeRange, topLevel bool) AuditKey {
	if fn == nil {
		return AuditKey{}
	}
	var extra []string
	pm := packIndexMask(seedParams, false, "p", &extra)
	sm := packIndexMask(secretParams, true, "s", &extra)
	fm := packFreeVarMask(fn.FreeVars, captured, &extra)
	slices.Sort(extra)
	return AuditKey{Fn: fn, ParamMask: pm, SecretMask: sm, FreeMask: fm, TopLevel: topLevel, ExtraSig: strings.Join(extra, ",")}
}

func packIndexMask(m map[int]bool, requireTrue bool, prefix string, extra *[]string) uint64 {
	var mask uint64
	for idx, v := range m {
		if requireTrue && !v {
			continue
		}
		if idx >= 0 && idx < 64 {
			mask |= 1 << uint(idx)
		} else if idx >= 64 {
			*extra = append(*extra, prefix+strconv.Itoa(idx))
		}
	}
	return mask
}

func packFreeVarMask(fvs []*ssa.FreeVar, captured map[ssa.Value]ScopeRange, extra *[]string) uint64 {
	var mask uint64
	for i, fv := range fvs {
		if _, ok := captured[fv]; !ok {
			continue
		}
		if i < 64 {
			mask |= 1 << uint(i)
		} else {
			*extra = append(*extra, "f"+strconv.Itoa(i))
		}
	}
	return mask
}

type AuditTracker struct {
	minDepth   map[AuditKey]int
	inProgress map[AuditKey]bool
	returnMask map[AuditKey]uint64
}

func NewAuditTracker() *AuditTracker {
	return &AuditTracker{minDepth: map[AuditKey]int{}, inProgress: map[AuditKey]bool{}, returnMask: map[AuditKey]uint64{}}
}

func (t *AuditTracker) Enter(fn *ssa.Function, seedParams, secretParams map[int]bool, captured map[ssa.Value]ScopeRange, depth, maxDepth int) (AuditKey, func(), EnterStatus) {
	if fn == nil || len(fn.Blocks) == 0 {
		return AuditKey{}, nil, EnterSkip
	}
	if depth > maxDepth {
		return AuditKey{}, nil, EnterDepthExceeded
	}
	key := MakeAuditKey(fn, seedParams, secretParams, captured, depth == 0)
	if t.inProgress[key] {
		return key, nil, EnterSkip
	}
	if prevDepth, ok := t.minDepth[key]; len(captured) == 0 && ok && depth >= prevDepth {
		return key, nil, EnterSkip
	}
	t.inProgress[key] = true
	if len(captured) == 0 {
		t.minDepth[key] = depth
	}
	return key, func() { delete(t.inProgress, key) }, EnterOK
}

func (t *AuditTracker) RecordReturnMask(key AuditKey, mask uint64) {
	if t != nil && mask != 0 {
		t.returnMask[key] |= mask
	}
}
func (t *AuditTracker) ReturnMask(key AuditKey) uint64 {
	if t == nil {
		return 0
	}
	return t.returnMask[key]
}

func RunScopedFixpoint(fn *ssa.Function, scoped, outerShared map[ssa.Value]ScopeRange, prop func(ssa.Instruction) bool, nested func(ssa.Instruction)) {
	for {
		RunFixpoint(fn, prop)
		before := maps.Clone(scoped)
		ForEachInst(fn, nested)
		if maps.Equal(scoped, before) {
			break
		}
	}
	FlushFreeVarsToOuter(fn, scoped, outerShared)
}

func ReportDepthExceeded(pass *analysis.Pass, diags *[]vetutil.Diag, fn *ssa.Function, siteInst ssa.Instruction, msg string) {
	reportFn := fn
	if siteInst != nil && siteInst.Parent() != nil {
		reportFn = siteInst.Parent()
	}
	AppendDiag(pass, diags, reportFn, siteInst, msg)
}

func SeedScopeParams(fn *ssa.Function, seedParams, secretParams map[int]bool, captured map[ssa.Value]ScopeRange, ownScope ScopeRange) (map[ssa.Value]ScopeRange, map[ssa.Value]bool) {
	scoped, callerParams := make(map[ssa.Value]ScopeRange, len(seedParams)+len(captured)), make(map[ssa.Value]bool)
	if fn == nil {
		return scoped, callerParams
	}
	for i, p := range fn.Params {
		if seedParams[i] {
			sc := ownScope
			sc.SecretOnly = secretParams[i]
			scoped[p] = sc
		} else {
			callerParams[p] = true
		}
	}
	for v, sc := range captured {
		scoped[v] = sc
	}
	return scoped, callerParams
}

func ForEachInst(fn *ssa.Function, visit func(ssa.Instruction)) {
	if fn == nil || visit == nil {
		return
	}
	for _, block := range fn.Blocks {
		for _, inst := range block.Instrs {
			visit(inst)
		}
	}
}
func ForEachFuncInst(funcs []*ssa.Function, visit func(*ssa.Function, ssa.Instruction)) {
	for _, fn := range funcs {
		ForEachInst(fn, func(inst ssa.Instruction) { visit(fn, inst) })
	}
}
func RunFixpoint(fn *ssa.Function, step func(ssa.Instruction) bool) {
	if fn == nil || step == nil {
		return
	}
	for {
		changed := false
		ForEachInst(fn, func(inst ssa.Instruction) { changed = step(inst) || changed })
		if !changed {
			return
		}
	}
}

func AppendDiag(pass *analysis.Pass, diags *[]vetutil.Diag, fn *ssa.Function, inst ssa.Instruction, msg string) {
	pos := ResolvePos(pass, fn, inst)
	if !pos.IsValid() && IsPkgInitFunc(fn) && pass != nil {
		pos = firstProdFilePos(pass)
	}
	if pos.IsValid() {
		*diags = append(*diags, vetutil.Diag{Pos: pos, End: pos, Msg: msg})
	}
}

func HasRecvParam(fn *ssa.Function) int {
	if fn != nil && fn.Signature != nil && fn.Signature.Recv() != nil {
		return 1
	}
	return 0
}

func CollectCallSeeds(rc ResolvedCall, scoped map[ssa.Value]ScopeRange, maxParams int, allow func(ssa.Value) bool) map[int]bool {
	seeds, offset := make(map[int]bool), 0
	if rc.Recv != nil {
		if _, ok := scoped[rc.Recv]; ok && (allow == nil || allow(rc.Recv)) {
			seeds[0] = true
		}
		offset = 1
	}
	for i, arg := range rc.UserArgs {
		if idx := offset + i; maxParams > 0 && idx >= maxParams {
			break
		} else if _, ok := scoped[arg]; ok && (allow == nil || allow(arg)) {
			seeds[idx] = true
		}
	}
	return seeds
}

func SeedTypedValues(funcs []*ssa.Function, match func(types.Type) bool, mark func(ssa.Value) bool) {
	if match == nil || mark == nil {
		return
	}
	for _, fn := range funcs {
		if fn == nil {
			continue
		}
		for _, p := range fn.Params {
			if match(p.Type()) {
				mark(p)
			}
		}
		ForEachInst(fn, func(inst ssa.Instruction) {
			if val, ok := inst.(ssa.Value); ok && match(val.Type()) {
				mark(val)
			}
		})
	}
}

func PropagateClosureFreeVars(mc *ssa.MakeClosure, tainted map[ssa.Value]bool) bool {
	if mc == nil || tainted == nil {
		return false
	}
	target, ok := mc.Fn.(*ssa.Function)
	if !ok || target == nil {
		return false
	}
	changed := false
	for i, b := range mc.Bindings {
		if i < len(target.FreeVars) && tainted[b] && !tainted[target.FreeVars[i]] {
			tainted[target.FreeVars[i]], changed = true, true
		}
	}
	return changed
}
