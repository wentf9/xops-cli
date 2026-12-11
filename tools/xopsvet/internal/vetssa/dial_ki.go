package vetssa

import (
	"go/types"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"
)

const (
	DialPkgPath = vetutil.ModulePrefix + "/core/internal/sshnet/dial"

	sshCryptoPkgPath = "golang.org/x/crypto/ssh"
)

func IsDialProdOrWhitebox(pkgInfo vetutil.PkgInfo) bool {
	return !pkgInfo.IsExternalTest && pkgInfo.BasePath == DialPkgPath
}

func CollectDialKIClosures(pkgInfo vetutil.PkgInfo, s *buildssa.SSA) map[*ssa.Function]bool {
	out := make(map[*ssa.Function]bool)
	if !IsDialProdOrWhitebox(pkgInfo) || s == nil {
		return out
	}
	ForEachFuncInst(AllFuncs(s), func(_ *ssa.Function, inst ssa.Instruction) {
		call, ok := inst.(ssa.CallInstruction)
		if !ok {
			return
		}
		rc := ResolveCall(s, call)
		if vetutil.IsPkgSymbol(rc.FuncObj, sshCryptoPkgPath, "KeyboardInteractive") && len(rc.UserArgs) >= 1 {
			if fn := extractExclusiveKIClosure(rc.UserArgs[0], call); fn != nil && HasKIChallengeSignature(fn.Signature) {
				out[fn] = true
			}
		}
	})
	return out
}

func extractExclusiveKIClosure(arg ssa.Value, kiCall ssa.CallInstruction) *ssa.Function {
	expectedRef := ssa.Instruction(kiCall)
	for {
		ct, ok := arg.(*ssa.ChangeType)
		if !ok {
			break
		}
		if !hasSingleNonDebugRef(ct, expectedRef) {
			return nil
		}
		arg, expectedRef = ct.X, ct
	}
	if mc, ok := arg.(*ssa.MakeClosure); ok {
		fn, isFn := mc.Fn.(*ssa.Function)
		if isFn && fn != nil && fn.Parent() != nil && !IsBoundWrapper(fn) &&
			hasSingleNonDebugRef(fn, mc) && hasSingleNonDebugRef(mc, expectedRef) {
			return fn
		}
		return nil
	}
	if fn, ok := arg.(*ssa.Function); ok && fn != nil && fn.Parent() != nil && !IsBoundWrapper(fn) && hasSingleNonDebugRef(fn, expectedRef) {
		return fn
	}
	return nil
}

func hasSingleNonDebugRef(v ssa.Value, expected ssa.Instruction) bool {
	if v == nil || v.Referrers() == nil {
		return false
	}
	count := 0
	for _, ref := range *v.Referrers() {
		if _, isDbg := ref.(*ssa.DebugRef); isDbg {
			continue
		}
		if ref != expected {
			return false
		}
		count++
	}
	return count == 1
}

func EnclosingKIFunc(fn *ssa.Function, kiClosures map[*ssa.Function]bool) *ssa.Function {
	if len(kiClosures) == 0 {
		return nil
	}
	for cur := fn; cur != nil; cur = cur.Parent() {
		if kiClosures[cur] {
			return cur
		}
	}
	return nil
}

func HasKIChallengeSignature(sig *types.Signature) bool {
	if sig == nil || sig.Recv() != nil || sig.Variadic() || sig.Results() == nil || sig.Params() == nil ||
		sig.Results().Len() != 2 || sig.Params().Len() != 4 {
		return false
	}
	return IsExactStringSlice(sig.Results().At(0).Type()) && vetutil.IsErrorInterfaceType(sig.Results().At(1).Type()) &&
		IsExactBasicString(sig.Params().At(0).Type()) && IsExactBasicString(sig.Params().At(1).Type()) &&
		IsExactStringSlice(sig.Params().At(2).Type()) && isExactBoolSlice(sig.Params().At(3).Type())
}

func IsDialKIAnswersReturn(pkgInfo vetutil.PkgInfo, fn *ssa.Function, ret *ssa.Return) bool {
	return IsDialProdOrWhitebox(pkgInfo) && fn != nil && ret != nil && len(ret.Results) == 2 && HasKIChallengeSignature(fn.Signature)
}

func IsPlainSecretParamType(t types.Type) bool { return vetutil.IsPlainSecretParamType(t) }

func IsExactBasicString(t types.Type) bool {
	if t == nil {
		return false
	}
	b, ok := types.Unalias(t).(*types.Basic)
	return ok && b.Kind() == types.String
}

func IsExactStringSlice(t types.Type) bool {
	if t == nil {
		return false
	}
	sl, ok := types.Unalias(t).(*types.Slice)
	return ok && IsExactBasicString(sl.Elem())
}

func isExactBoolSlice(t types.Type) bool {
	if t == nil {
		return false
	}
	sl, ok := types.Unalias(t).(*types.Slice)
	if !ok {
		return false
	}
	b, ok := types.Unalias(sl.Elem()).(*types.Basic)
	return ok && b.Kind() == types.Bool
}

func IsDialKIAnswersStore(pkgInfo vetutil.PkgInfo, kiFn *ssa.Function, ins *ssa.Store) ([]ssa.Value, ScopeRange, bool) {
	if kiFn == nil || ins == nil || !IsDialProdOrWhitebox(pkgInfo) {
		return nil, ScopeRange{}, false
	}
	if ins.Val == nil || !IsExactBasicString(ins.Val.Type()) {
		return nil, ScopeRange{}, false
	}
	ia, ok := ins.Addr.(*ssa.IndexAddr)
	if !ok || !IsExactStringSlice(ia.X.Type()) {
		return nil, ScopeRange{}, false
	}
	kiScope := ScopeRangeOfFunc(kiFn)
	auditRoots, ok := CollectKIAnswersAuditRoots(ia.X, kiFn, kiScope)
	if !ok {
		return nil, ScopeRange{}, false
	}
	return auditRoots, kiScope, true
}

func CollectKIAnswersAuditRoots(sliceVal ssa.Value, kiFn *ssa.Function, kiScope ScopeRange) ([]ssa.Value, bool) {
	if sliceVal == nil || kiFn == nil || !kiScope.Valid() {
		return nil, false
	}
	roots, cells, ok := WriteTargetAndTraversedCells(sliceVal, true)
	if !ok || len(roots) == 0 {
		return nil, false
	}
	var auditRoots []ssa.Value
	if !collectDirectKIOwnedValues(roots, kiFn, kiScope, &auditRoots) ||
		!collectDirectKIOwnedValues(cells, kiFn, kiScope, &auditRoots) ||
		!collectDirectKIOwnedValues(RootStorageValues(sliceVal, true), kiFn, kiScope, &auditRoots) {
		return nil, false
	}
	return auditRoots, len(auditRoots) > 0
}

func collectDirectKIOwnedValues(vals []ssa.Value, kiFn *ssa.Function, kiScope ScopeRange, out *[]ssa.Value) bool {
	for _, v := range vals {
		if fv, isFV := v.(*ssa.FreeVar); isFV {
			origins := TraceFreeVarOrigins(fv)
			if len(origins) == 0 {
				return false
			}
			for _, orig := range origins {
				if !isDirectlyOwnedByFunc(orig, kiFn, kiScope) {
					return false
				}
				appendUniqueValue(out, orig)
			}
			continue
		}
		if !isDirectlyOwnedByFunc(v, kiFn, kiScope) {
			return false
		}
		appendUniqueValue(out, v)
	}
	return true
}

func isDirectlyOwnedByFunc(v ssa.Value, owner *ssa.Function, ownerScope ScopeRange) bool {
	if v == nil || owner == nil || !ownerScope.Valid() {
		return false
	}
	switch r := v.(type) {
	case *ssa.Alloc:
		return r.Parent() == owner && r.Pos().IsValid() && r.Pos() >= ownerScope.Start && r.Pos() <= ownerScope.End
	case *ssa.MakeSlice:
		return r.Parent() == owner && r.Pos().IsValid() && r.Pos() >= ownerScope.Start && r.Pos() <= ownerScope.End
	default:
		return false
	}
}
