package vetssa

import (
	"go/token"
	"go/types"
	"strings"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"
)

func IsDialProd(pass *analysis.Pass, pkgInfo vetutil.PkgInfo, fn *ssa.Function, inst ssa.Instruction) bool {
	if pass == nil || pass.Fset == nil || !IsDialProdOrWhitebox(pkgInfo) {
		return false
	}
	pos := ResolvePos(pass, fn, inst)
	if !pos.IsValid() {
		return false
	}
	tf := pass.Fset.File(pos)
	return tf != nil && !strings.HasSuffix(tf.Name(), "_test.go")
}

func CollectDialPasswordClosures(pass *analysis.Pass, pkgInfo vetutil.PkgInfo, s *buildssa.SSA) map[*ssa.Function]bool {
	out := make(map[*ssa.Function]bool)
	if !IsDialProdOrWhitebox(pkgInfo) || s == nil {
		return out
	}
	ForEachFuncInst(AllFuncs(s), func(callerFn *ssa.Function, inst ssa.Instruction) {
		call, ok := inst.(ssa.CallInstruction)
		if !ok || !IsDialProd(pass, pkgInfo, callerFn, call) {
			return
		}
		rc := ResolveCall(s, call)
		if vetutil.IsPkgSymbol(rc.FuncObj, sshCryptoPkgPath, "PasswordCallback") && len(rc.UserArgs) >= 1 {
			fn := extractExclusiveKIClosure(rc.UserArgs[0], call)
			if fn != nil && HasPasswordCallbackSignature(fn.Signature) && IsDialProd(pass, pkgInfo, fn, nil) {
				out[fn] = true
			}
		}
	})
	return out
}

func EnclosingPasswordFunc(fn *ssa.Function, pwClosures map[*ssa.Function]bool) *ssa.Function {
	return EnclosingKIFunc(fn, pwClosures)
}

func HasPasswordCallbackSignature(sig *types.Signature) bool {
	if sig == nil || sig.Recv() != nil || sig.Variadic() || sig.Results() == nil || sig.Results().Len() != 2 {
		return false
	}
	if sig.Params() != nil && sig.Params().Len() != 0 {
		return false
	}
	return IsExactBasicString(sig.Results().At(0).Type()) && vetutil.IsErrorInterfaceType(sig.Results().At(1).Type())
}

func IsDialPasswordReturn(pass *analysis.Pass, pkgInfo vetutil.PkgInfo, fn *ssa.Function, ret *ssa.Return) bool {
	return IsDialProd(pass, pkgInfo, fn, ret) && fn != nil && ret != nil && len(ret.Results) == 2 && HasPasswordCallbackSignature(fn.Signature)
}

func IsDialPasswordStore(pass *analysis.Pass, pkgInfo vetutil.PkgInfo, pwFn *ssa.Function, ins *ssa.Store) ([]ssa.Value, ScopeRange, bool) {
	if pwFn == nil || ins == nil || !IsDialProd(pass, pkgInfo, ins.Parent(), ins) {
		return nil, ScopeRange{}, false
	}
	if ins.Val == nil || !IsExactBasicString(ins.Val.Type()) {
		return nil, ScopeRange{}, false
	}
	fv, ok := ins.Addr.(*ssa.FreeVar)
	if !ok || !isExactStringPtr(fv.Type()) {
		return nil, ScopeRange{}, false
	}
	pwScope := ScopeRangeOfFunc(pwFn)
	if !pwScope.Valid() {
		return nil, ScopeRange{}, false
	}
	origins := TraceFreeVarOrigins(fv)
	if len(origins) == 0 {
		return nil, ScopeRange{}, false
	}
	var auditRoots []ssa.Value
	for _, orig := range origins {
		alloc, isAlloc := orig.(*ssa.Alloc)
		if !isAlloc || !isExactStringPtr(alloc.Type()) || !isDirectlyOwnedByFunc(alloc, pwFn, pwScope) || !isUnescapedLocalStringCell(alloc) {
			return nil, ScopeRange{}, false
		}
		appendUniqueValue(&auditRoots, alloc)
	}
	return auditRoots, pwScope, len(auditRoots) > 0
}

func isExactStringPtr(t types.Type) bool {
	if t == nil {
		return false
	}
	ptr, ok := types.Unalias(t).(*types.Pointer)
	return ok && IsExactBasicString(ptr.Elem())
}

func isUnescapedLocalStringCell(alloc *ssa.Alloc) bool {
	return checkUnescapedStringCell(alloc, map[ssa.Value]uint8{})
}

func checkUnescapedStringCell(cell ssa.Value, state map[ssa.Value]uint8) bool {
	if cell == nil || cell.Referrers() == nil || state[cell] == cellVisiting {
		return false
	}
	if state[cell] == cellVerified {
		return true
	}
	state[cell] = cellVisiting
	for _, ref := range *cell.Referrers() {
		if !isSafeStringCellRef(cell, ref, state) {
			return false
		}
	}
	state[cell] = cellVerified
	return true
}

func isSafeStringCellRef(cell ssa.Value, ref ssa.Instruction, state map[ssa.Value]uint8) bool {
	switch r := ref.(type) {
	case *ssa.Store:
		return r.Addr == cell && r.Val != cell
	case *ssa.UnOp:
		return r.Op == token.MUL
	case *ssa.DebugRef:
		return true
	case *ssa.MakeClosure:
		return isSafeStringCellClosure(r, cell, state)
	default:
		return false
	}
}

func isSafeStringCellClosure(mc *ssa.MakeClosure, cell ssa.Value, state map[ssa.Value]uint8) bool {
	fn, ok := mc.Fn.(*ssa.Function)
	if !ok || fn == nil {
		return false
	}
	matched := false
	for i, b := range mc.Bindings {
		if b != cell {
			continue
		}
		matched = true
		if i >= len(fn.FreeVars) || !checkUnescapedStringCell(fn.FreeVars[i], state) {
			return false
		}
	}
	return matched
}
