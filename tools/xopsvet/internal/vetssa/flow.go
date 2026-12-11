package vetssa

import (
	"go/token"
	"go/types"
	"slices"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"
)

func IsFreshLocalSlice(v ssa.Value) bool { return isFreshLocalSlice(v, make(map[ssa.Value]bool)) }

func isFreshLocalSlice(v ssa.Value, visiting map[ssa.Value]bool) bool {
	if v == nil || visiting[v] {
		return false
	}
	visiting[v] = true
	defer delete(visiting, v)
	switch val := v.(type) {
	case *ssa.MakeSlice:
		return true
	case *ssa.Const:
		return val.IsNil()
	case *ssa.Slice:
		if alloc, ok := val.X.(*ssa.Alloc); ok {
			return isLocalArrayAlloc(alloc)
		}
		return isFreshLocalSlice(val.X, visiting)
	case *ssa.Convert:
		if _, ok := types.Unalias(val.Type()).Underlying().(*types.Slice); !ok {
			return false
		}
		b, ok := types.Unalias(val.X.Type()).Underlying().(*types.Basic)
		return ok && (b.Kind() == types.UntypedNil || b.Info()&types.IsString != 0)
	case *ssa.ChangeType:
		return isFreshLocalSlice(val.X, visiting)
	case *ssa.Phi:
		return len(val.Edges) > 0 && !slices.ContainsFunc(val.Edges, func(e ssa.Value) bool { return !isFreshLocalSlice(e, visiting) })
	default:
		return false
	}
}

func isLocalArrayAlloc(alloc *ssa.Alloc) bool {
	if alloc == nil {
		return false
	}
	if alloc.Comment == "makeslice" {
		return true
	}
	ptr, ok := types.Unalias(alloc.Type()).(*types.Pointer)
	if !ok {
		return false
	}
	_, isArr := types.Unalias(ptr.Elem()).Underlying().(*types.Array)
	return isArr
}

func rootStorageStep(v ssa.Value, traverseFields bool) (ssa.Value, bool) {
	switch val := v.(type) {
	case *ssa.Slice:
		return val.X, true
	case *ssa.SliceToArrayPointer:
		return val.X, true
	case *ssa.IndexAddr:
		return val.X, true
	case *ssa.FieldAddr:
		return val.X, traverseFields
	case *ssa.ChangeType:
		return val.X, true
	case *ssa.Convert:
		return val.X, true
	case *ssa.MultiConvert:
		return val.X, true
	case *ssa.MakeInterface:
		return val.X, true
	case *ssa.ChangeInterface:
		return val.X, true
	}
	return nil, false
}

func TraceFreeVarOrigins(fv *ssa.FreeVar) []ssa.Value {
	var origins []ssa.Value
	traceFreeVar(fv, make(map[ssa.Value]bool), &origins)
	return origins
}

func traceFreeVar(v ssa.Value, seen map[ssa.Value]bool, origins *[]ssa.Value) {
	if v == nil || seen[v] {
		return
	}
	seen[v] = true
	if next, ok := rootStorageStep(v, true); ok {
		traceFreeVar(next, seen, origins)
		return
	}
	switch val := v.(type) {
	case *ssa.FreeVar:
		traceFreeVarFromParent(val, seen, origins)
	case *ssa.Phi:
		for _, e := range val.Edges {
			traceFreeVar(e, seen, origins)
		}
	default:
		*origins = append(*origins, val)
	}
}

func traceFreeVarFromParent(fv *ssa.FreeVar, seen map[ssa.Value]bool, origins *[]ssa.Value) {
	fn, fvIdx := fv.Parent(), -1
	if fn != nil && fn.Parent() != nil {
		fvIdx = slices.Index(fn.FreeVars, fv)
	}
	if fvIdx < 0 {
		*origins = append(*origins, fv)
		return
	}
	found := false
	ForEachInst(fn.Parent(), func(inst ssa.Instruction) {
		if mc, ok := inst.(*ssa.MakeClosure); ok && mc.Fn == fn && fvIdx < len(mc.Bindings) {
			found = true
			traceFreeVar(mc.Bindings[fvIdx], seen, origins)
		}
	})
	if !found {
		*origins = append(*origins, fv)
	}
}

func IsValueOwnedInScope(root ssa.Value, scopeStart, scopeEnd token.Pos) bool {
	if root == nil || !scopeStart.IsValid() || !scopeEnd.IsValid() {
		return false
	}
	switch r := root.(type) {
	case *ssa.Alloc, *ssa.MakeSlice, *ssa.MakeMap:
		return r.Pos().IsValid() && r.Pos() >= scopeStart && r.Pos() <= scopeEnd
	default:
		return false
	}
}

func IsStdlibSyncIter(obj *types.Func) bool {
	if obj == nil {
		return false
	}
	switch vetutil.ObjectPkgPath(obj) {
	case "slices":
		return slices.Contains([]string{"All", "Values", "Backward", "Chunk"}, obj.Name())
	case "maps":
		return slices.Contains([]string{"All", "Keys", "Values"}, obj.Name())
	case "bytes", "strings":
		return slices.Contains([]string{"Lines", "SplitSeq", "SplitAfterSeq", "FieldsSeq"}, obj.Name())
	default:
		return false
	}
}

func FindYieldCall(s *buildssa.SSA, parentFn, yieldFn *ssa.Function) (ssa.CallInstruction, *ssa.MakeClosure, ResolvedCall) {
	if parentFn == nil || !IsYieldFunc(yieldFn) {
		return nil, nil, ResolvedCall{}
	}
	var foundCall ssa.CallInstruction
	var foundMC *ssa.MakeClosure
	ForEachInst(parentFn, func(inst ssa.Instruction) {
		if foundCall == nil {
			if mc, ok := inst.(*ssa.MakeClosure); ok && mc.Fn == yieldFn {
				if callInst := firstCallReferrer(mc); callInst != nil {
					foundCall, foundMC = callInst, mc
				}
			}
		}
	})
	if foundCall == nil {
		return nil, nil, ResolvedCall{}
	}
	return foundCall, foundMC, ResolveCall(s, foundCall)
}

func firstCallReferrer(v ssa.Value) ssa.CallInstruction {
	if v == nil || v.Referrers() == nil {
		return nil
	}
	for _, ref := range *v.Referrers() {
		if callInst, ok := ref.(ssa.CallInstruction); ok {
			return callInst
		}
	}
	return nil
}

func IsRuntimeSecretDo(obj *types.Func) bool { return vetutil.IsPkgSymbol(obj, "runtime/secret", "Do") }
