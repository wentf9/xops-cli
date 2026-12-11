package vetssa

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"
)

type ScopeRange struct {
	Start, End token.Pos
	SecretOnly bool
}

const (
	emptyScopeStart token.Pos = 2
	emptyScopeEnd   token.Pos = 1
)

func (s ScopeRange) Valid() bool { return s.Start.IsValid() && s.End.IsValid() && s.Start <= s.End }

func isUnsetScope(s ScopeRange) bool { return !s.Start.IsValid() || !s.End.IsValid() }
func isEmptyScope(s ScopeRange) bool { return s.Start.IsValid() && s.End.IsValid() && s.Start > s.End }

func TightenScope(a, b ScopeRange) ScopeRange {
	if isUnsetScope(a) {
		return b
	}
	if isUnsetScope(b) {
		return a
	}
	if isEmptyScope(a) || isEmptyScope(b) {
		return ScopeRange{Start: emptyScopeStart, End: emptyScopeEnd}
	}
	start, end := max(a.Start, b.Start), min(a.End, b.End)
	if start > end {
		return ScopeRange{Start: emptyScopeStart, End: emptyScopeEnd}
	}
	return ScopeRange{Start: start, End: end, SecretOnly: a.SecretOnly && b.SecretOnly}
}

func ScopeRangeOfFunc(fn *ssa.Function) ScopeRange {
	s, e, ok := FuncSyntaxRange(fn)
	if !ok {
		return ScopeRange{}
	}
	return ScopeRange{Start: s, End: e}
}

func UnaryFlowOperand(inst ssa.Instruction, includeRecvArrow bool) (ssa.Value, bool) {
	switch ins := inst.(type) {
	case *ssa.UnOp:
		return ins.X, ins.Op == token.MUL || ins.Op == token.XOR || ins.Op == token.SUB || ins.Op == token.NOT || (includeRecvArrow && ins.Op == token.ARROW)
	case *ssa.Slice:
		return ins.X, true
	case *ssa.SliceToArrayPointer:
		return ins.X, true
	case *ssa.Index:
		return ins.X, true
	case *ssa.IndexAddr:
		return ins.X, true
	case *ssa.Field:
		return ins.X, true
	case *ssa.FieldAddr:
		return ins.X, true
	case *ssa.Lookup:
		return ins.X, true
	case *ssa.Range:
		return ins.X, true
	case *ssa.Next:
		return ins.Iter, true
	case *ssa.Extract:
		return ins.Tuple, true
	case *ssa.Convert:
		return ins.X, true
	case *ssa.MultiConvert:
		return ins.X, true
	case *ssa.ChangeType:
		return ins.X, true
	case *ssa.MakeInterface:
		return ins.X, true
	case *ssa.ChangeInterface:
		return ins.X, true
	case *ssa.TypeAssert:
		return ins.X, true
	default:
		return nil, false
	}
}

func MarkValueScope(m map[ssa.Value]ScopeRange, v ssa.Value, sc ScopeRange) bool {
	if v == nil {
		return false
	}
	if prev, ok := m[v]; ok {
		if next := TightenScope(prev, sc); next != prev {
			m[v] = next
			return true
		}
		return false
	}
	m[v] = sc
	return true
}

func CombinedScope(m map[ssa.Value]ScopeRange, vals ...ssa.Value) (ScopeRange, bool) {
	var sc ScopeRange
	found := false
	for _, v := range vals {
		if vsc, ok := m[v]; ok {
			sc, found = TightenScope(sc, vsc), true
		}
	}
	return sc, found
}

func CollectCaptured(mc *ssa.MakeClosure, target *ssa.Function, outer map[ssa.Value]ScopeRange) map[ssa.Value]ScopeRange {
	if len(outer) == 0 || mc == nil || target == nil {
		return nil
	}
	out := make(map[ssa.Value]ScopeRange)
	for i, b := range mc.Bindings {
		if i < len(target.FreeVars) {
			if sc, ok := outer[b]; ok {
				out[target.FreeVars[i]] = sc
			}
		}
	}
	return out
}

func MarkRootsBackward(dst ssa.Value, sc ScopeRange, local, outerShared map[ssa.Value]ScopeRange) bool {
	changed := false
	for _, root := range RootStorageValues(dst, true) {
		if _, isGlobal := root.(*ssa.Global); isGlobal {
			continue
		}
		changed = MarkValueScope(local, root, sc) || changed
		if fv, ok := root.(*ssa.FreeVar); ok && outerShared != nil {
			markImmediateFreeVarBindings(fv, sc, outerShared)
		}
	}
	return changed
}

func FlushFreeVarsToOuter(fn *ssa.Function, local, outerShared map[ssa.Value]ScopeRange) {
	if fn == nil || outerShared == nil {
		return
	}
	for _, fv := range fn.FreeVars {
		if sc, ok := local[fv]; ok {
			markImmediateFreeVarBindings(fv, sc, outerShared)
		}
	}
}

func markImmediateFreeVarBindings(fv *ssa.FreeVar, sc ScopeRange, outerShared map[ssa.Value]ScopeRange) {
	fn := fv.Parent()
	if fn == nil || fn.Parent() == nil {
		return
	}
	if fvIdx := slices.Index(fn.FreeVars, fv); fvIdx >= 0 {
		ForEachInst(fn.Parent(), func(inst ssa.Instruction) {
			if mc, ok := inst.(*ssa.MakeClosure); ok && mc.Fn == fn && fvIdx < len(mc.Bindings) {
				MarkRootsBackward(mc.Bindings[fvIdx], sc, outerShared, nil)
			}
		})
	}
}

func PropagateBuiltinCopyAppend(call *ssa.Call, rc ResolvedCall, local, outerShared map[ssa.Value]ScopeRange) bool {
	if rc.Builtin == nil {
		return false
	}
	switch rc.Builtin.Name() {
	case "copy":
		if len(rc.UserArgs) >= 2 {
			if sc, ok := local[rc.UserArgs[1]]; ok {
				return MarkRootsBackward(rc.UserArgs[0], sc, local, outerShared)
			}
		}
	case "append":
		if sc, ok := CombinedScope(local, rc.UserArgs...); ok {
			changed := MarkValueScope(local, call, sc)
			if len(rc.UserArgs) > 0 && !IsNilConst(rc.UserArgs[0]) {
				changed = MarkRootsBackward(rc.UserArgs[0], sc, local, outerShared) || changed
			}
			return changed
		}
	}
	return false
}

func SeedAllParamIndices(fn *ssa.Function) map[int]bool {
	seeds := make(map[int]bool, len(fn.Params))
	for i := range fn.Params {
		seeds[i] = true
	}
	return seeds
}

func CheckStdlibYieldClosure(s *buildssa.SSA, parentFn, yieldFn *ssa.Function, parentScope ScopeRange, parentTaint map[ssa.Value]ScopeRange) (ssa.CallInstruction, map[int]bool, ScopeRange, bool) {
	callInst, _, rc := FindYieldCall(s, parentFn, yieldFn)
	if callInst == nil || rc.Common == nil {
		return nil, nil, ScopeRange{}, false
	}
	iterCalls, allStd := ResolveStdlibIterCalls(s, rc.Common.Value)
	if !allStd {
		return callInst, nil, ScopeRange{}, false
	}
	yieldScope, hasSeed := parentScope, false
	for _, ic := range iterCalls {
		if iterSc, ok := parentTaint[ic]; ok {
			yieldScope, hasSeed = TightenScope(yieldScope, iterSc), true
		} else if argSc, ok := CombinedScope(parentTaint, ResolveCall(s, ic).UserArgs...); ok {
			yieldScope, hasSeed = TightenScope(yieldScope, argSc), true
		}
	}
	if hasSeed {
		return callInst, SeedAllParamIndices(yieldFn), yieldScope, true
	}
	return callInst, nil, yieldScope, true
}

func IsIterSeqSignature(t types.Type) bool {
	if t == nil {
		return false
	}
	sig, ok := types.Unalias(t).Underlying().(*types.Signature)
	if !ok || sig.Params() == nil || sig.Params().Len() != 1 || (sig.Results() != nil && sig.Results().Len() != 0) {
		return false
	}
	ySig, ok := types.Unalias(sig.Params().At(0).Type()).Underlying().(*types.Signature)
	if !ok || ySig.Results() == nil || ySig.Results().Len() != 1 {
		return false
	}
	b, ok := types.Unalias(ySig.Results().At(0).Type()).Underlying().(*types.Basic)
	return ok && b.Kind() == types.Bool
}

type IterCallbackTarget struct {
	Fn *ssa.Function
	MC *ssa.MakeClosure
}

func ResolveDirectStdlibIterCallback(s *buildssa.SSA, rc ResolvedCall, scoped map[ssa.Value]ScopeRange) ([]IterCallbackTarget, ScopeRange, bool) {
	if rc.Common == nil || rc.Common.IsInvoke() || len(rc.UserArgs) != 1 || !IsIterSeqSignature(rc.Common.Value.Type()) {
		return nil, ScopeRange{}, false
	}
	iterSc, ok := scoped[rc.Common.Value]
	if !ok {
		return nil, ScopeRange{}, false
	}
	if _, allStd := ResolveStdlibIterCalls(s, rc.Common.Value); !allStd {
		return nil, ScopeRange{}, false
	}
	targets, allKnown := ResolveFuncValues(rc.UserArgs[0])
	if !allKnown || len(targets) == 0 {
		return nil, ScopeRange{}, false
	}
	out := make([]IterCallbackTarget, 0, len(targets))
	for _, tgt := range targets {
		item, ok := iterCallbackTargetFromValue(tgt)
		if !ok {
			return nil, ScopeRange{}, false
		}
		out = append(out, item)
	}
	return out, iterSc, true
}

func iterCallbackTargetFromValue(tgt ssa.Value) (IterCallbackTarget, bool) {
	switch t := tgt.(type) {
	case *ssa.MakeClosure:
		fn, ok := t.Fn.(*ssa.Function)
		return IterCallbackTarget{Fn: fn, MC: t}, ok && fn != nil && len(fn.Blocks) > 0 && !IsBoundWrapper(fn)
	case *ssa.Function:
		return IterCallbackTarget{Fn: t}, len(t.Blocks) > 0 && !IsBoundWrapper(t)
	default:
		return IterCallbackTarget{}, false
	}
}

func ResolveStdlibIterCalls(s *buildssa.SSA, v ssa.Value) ([]*ssa.Call, bool) {
	var calls []*ssa.Call
	ok := collectStdlibIterCalls(s, v, make(map[ssa.Value]bool), &calls)
	return calls, ok && len(calls) > 0
}

func collectStdlibIterCalls(s *buildssa.SSA, v ssa.Value, seen map[ssa.Value]bool, out *[]*ssa.Call) bool {
	if v == nil {
		return false
	}
	if seen[v] {
		return true
	}
	seen[v] = true
	if inner, ok := unwrapFuncWrapper(v); ok {
		return collectStdlibIterCalls(s, inner, seen, out)
	}
	switch val := v.(type) {
	case *ssa.Call:
		if !IsStdlibSyncIter(ResolveCall(s, val).FuncObj) {
			return false
		}
		*out = append(*out, val)
		return true
	case *ssa.Phi:
		return len(val.Edges) > 0 && !slices.ContainsFunc(val.Edges, func(e ssa.Value) bool {
			return !IsNilConst(e) && !collectStdlibIterCalls(s, e, seen, out)
		})
	case *ssa.UnOp:
		alloc, ok := val.X.(*ssa.Alloc)
		if val.Op != token.MUL || !ok {
			return false
		}
		vals, found, safe := scanCellStores(alloc, nil)
		return safe && found && !slices.ContainsFunc(vals, func(sv ssa.Value) bool { return !collectStdlibIterCalls(s, sv, seen, out) })
	default:
		return false
	}
}

func AllRootsOwnedInScope(addr ssa.Value, sc ScopeRange, callerParams map[ssa.Value]bool) bool {
	roots, allKnown := WriteTargetRoots(addr, true)
	if !allKnown || len(roots) == 0 {
		return false
	}
	return !slices.ContainsFunc(roots, func(root ssa.Value) bool {
		return root == nil || callerParams[root] || !isRootOwned(root, sc)
	})
}

func isRootOwned(root ssa.Value, sc ScopeRange) bool {
	if fv, ok := root.(*ssa.FreeVar); ok {
		origins := TraceFreeVarOrigins(fv)
		return len(origins) > 0 && !slices.ContainsFunc(origins, func(o ssa.Value) bool { return !IsValueOwnedInScope(o, sc.Start, sc.End) })
	}
	return IsValueOwnedInScope(root, sc.Start, sc.End)
}

func IsAllowedSliceWriteDst(dst ssa.Value, sc ScopeRange, callerParams map[ssa.Value]bool) bool {
	return IsFreshLocalSlice(dst) || AllRootsOwnedInScope(dst, sc, callerParams)
}

func ExtractVarargsElements(arg ssa.Value) []ssa.Value {
	sl, ok := arg.(*ssa.Slice)
	if !ok {
		return nil
	}
	alloc, ok := sl.X.(*ssa.Alloc)
	if !ok || alloc.Comment != "varargs" || alloc.Referrers() == nil {
		return nil
	}
	var elems []ssa.Value
	for _, ref := range *alloc.Referrers() {
		if ia, ok := ref.(*ssa.IndexAddr); ok && ia.Referrers() != nil {
			for _, stRef := range *ia.Referrers() {
				if st, ok := stRef.(*ssa.Store); ok && st.Addr == ia {
					elems = append(elems, st.Val)
				}
			}
		}
	}
	return elems
}

func IsVarargsSliceStore(addr ssa.Value) bool {
	ia, ok := addr.(*ssa.IndexAddr)
	if !ok {
		return false
	}
	alloc, ok := ia.X.(*ssa.Alloc)
	return ok && alloc.Comment == "varargs"
}

func IsBoundMethodVal(mc *ssa.MakeClosure) bool {
	if mc == nil {
		return false
	}
	fn, ok := mc.Fn.(*ssa.Function)
	return ok && IsBoundWrapper(fn)
}

func IsNilConst(v ssa.Value) bool { c, ok := v.(*ssa.Const); return ok && c.IsNil() }

func UnwrapDirectParam(v ssa.Value) *ssa.Parameter {
	for {
		switch val := v.(type) {
		case *ssa.Parameter:
			return val
		case *ssa.ChangeType:
			v = val.X
		case *ssa.Convert:
			v = val.X
		default:
			return nil
		}
	}
}

func UnwrapInterface(v ssa.Value) ssa.Value {
	for {
		switch val := v.(type) {
		case *ssa.MakeInterface:
			v = val.X
		case *ssa.ChangeInterface:
			v = val.X
		case *ssa.ChangeType:
			v = val.X
		default:
			return v
		}
	}
}
