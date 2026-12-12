package secrettaint

import (
	"go/token"
	"go/types"
	"slices"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/secretfact"
	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetssa"
	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"
)

const portsPkgPath = vetutil.ModulePrefix + "/core/ports"

func (ts *taintScope) checkDialKIAnswersStore(ins *ssa.Store) bool {
	kiRoots, _, ok := vetssa.IsDialKIAnswersStore(ts.eng.pkgInfo, ts.kiFn, ins)
	if !ok {
		return false
	}
	for _, r := range kiRoots {
		if !slices.Contains(ts.eng.kiTaintedRoots[ts.kiFn], r) {
			ts.eng.kiTaintedRoots[ts.kiFn] = append(ts.eng.kiTaintedRoots[ts.kiFn], r)
		}
	}
	return true
}

func (e *taintEngine) auditDialKIFunc(kiFn *ssa.Function, roots []ssa.Value) {
	kiScope := vetssa.ScopeRangeOfFunc(kiFn)
	tainted := make(map[ssa.Value]vetssa.ScopeRange, len(roots))
	for _, r := range roots {
		tainted[r] = kiScope
	}
	_, callerParams := vetssa.SeedScopeParams(kiFn, nil, nil, nil, kiScope)
	e.runScopeAudit(vetssa.AuditKey{}, kiFn, tainted, callerParams, kiScope, 0, nil, kiFn)
}

func (ts *taintScope) checkDialPasswordStore(ins *ssa.Store) bool {
	pwRoots, _, ok := vetssa.IsDialPasswordStore(ts.eng.pass, ts.eng.pkgInfo, ts.pwFn, ins)
	if !ok {
		return false
	}
	for _, r := range pwRoots {
		if !slices.Contains(ts.eng.pwTaintedRoots[ts.pwFn], r) {
			ts.eng.pwTaintedRoots[ts.pwFn] = append(ts.eng.pwTaintedRoots[ts.pwFn], r)
		}
	}
	return true
}

func (e *taintEngine) auditDialPasswordFunc(pwFn *ssa.Function, roots []ssa.Value) {
	pwScope := vetssa.ScopeRangeOfFunc(pwFn)
	tainted := make(map[ssa.Value]vetssa.ScopeRange, len(roots))
	for _, r := range roots {
		tainted[r] = pwScope
	}
	_, callerParams := vetssa.SeedScopeParams(pwFn, nil, nil, nil, pwScope)
	e.runScopeAudit(vetssa.AuditKey{}, pwFn, tainted, callerParams, pwScope, 0, nil, nil)
}

func (ts *taintScope) isAllowedNarrowConsumerCall(callInst ssa.CallInstruction, rc vetssa.ResolvedCall, inSc vetssa.ScopeRange) bool {
	if ts.isAllowedVaultNarrowCall(callInst, rc, inSc) {
		return true
	}
	if ts.isAllowedPrivEscalationWrite(rc) {
		return true
	}
	return ts.isAllowedX11DisplaySetupWrite(callInst, rc)
}

func (ts *taintScope) isAllowedX11DisplaySetupWrite(callInst ssa.CallInstruction, rc vetssa.ResolvedCall) bool {
	if ts.eng.pkgInfo.IsExternalTest || ts.eng.pkgInfo.Layer != vetutil.LayerCoreSSHNetDial {
		return false
	}
	if vetssa.IsInstInTestFile(ts.eng.pass, ts.fn, callInst) {
		return false
	}
	if rc.FuncObj == nil || rc.Recv == nil || len(rc.UserArgs) != 1 || ts.isTainted(rc.Recv) {
		return false
	}
	if !isAllowedX11WriteMethod(rc.FuncObj) {
		return false
	}
	return tracesOnlyToX11DisplayConn(ts.eng.ssaInfo, rc.Recv, map[ssa.Value]bool{}, map[*ssa.Function]bool{})
}

func isAllowedX11WriteMethod(fn *types.Func) bool {
	if fn == nil || fn.Name() != "Write" {
		return false
	}
	named, ok := secretfact.RecvNamedType(fn)
	return ok && vetutil.IsPkgSymbol(named.Obj(), "net", "Conn")
}

func tracesOnlyToX11DisplayConn(s *buildssa.SSA, v ssa.Value, visiting map[ssa.Value]bool, seenFn map[*ssa.Function]bool) bool {
	v = vetssa.UnwrapInterface(v)
	if v == nil || visiting[v] {
		return false
	}
	visiting[v] = true
	defer delete(visiting, v)
	switch val := v.(type) {
	case *ssa.Extract:
		return traceX11DisplayConnCall(s, val.Tuple, val.Index, visiting, seenFn)
	case *ssa.Call:
		return traceX11DisplayConnCall(s, val, 0, visiting, seenFn)
	case *ssa.Phi:
		return allNonNilEdgesMatch(val.Edges, func(e ssa.Value) bool { return tracesOnlyToX11DisplayConn(s, e, visiting, seenFn) })
	case *ssa.FreeVar:
		origins := vetssa.TraceFreeVarOrigins(val)
		return len(origins) > 0 && !slices.ContainsFunc(origins, func(o ssa.Value) bool { return !tracesOnlyToX11DisplayConn(s, o, visiting, seenFn) })
	case *ssa.Alloc:
		vals, ok := collectCellStoreValues(val, map[ssa.Value]bool{})
		return ok && !slices.ContainsFunc(vals, func(sv ssa.Value) bool { return !tracesOnlyToX11DisplayConn(s, sv, visiting, seenFn) })
	case *ssa.UnOp:
		return val.Op == token.MUL && tracesOnlyToX11DisplayConn(s, val.X, visiting, seenFn)
	default:
		return false
	}
}

func traceX11DisplayConnCall(s *buildssa.SSA, callVal ssa.Value, retSlot int, visiting map[ssa.Value]bool, seenFn map[*ssa.Function]bool) bool {
	call, ok := callVal.(*ssa.Call)
	if !ok {
		return false
	}
	rc := vetssa.ResolveCall(s, call)
	if retSlot == 0 && isAllowedX11DisplayDialCtor(rc.FuncObj) {
		return true
	}
	if rc.TargetFn != nil && vetssa.IsSamePackageFunc(s, rc.TargetFn) && len(rc.TargetFn.Blocks) > 0 {
		return samePkgReturnsMatch(rc.TargetFn, retSlot, seenFn, func(rv ssa.Value) bool {
			return tracesOnlyToX11DisplayConn(s, rv, visiting, seenFn)
		})
	}
	return false
}

func isAllowedX11DisplayDialCtor(fn *types.Func) bool {
	if fn == nil || fn.Name() != "DialDisplay" {
		return false
	}
	named, ok := secretfact.RecvNamedType(fn)
	return ok && vetutil.IsPkgSymbol(named.Obj(), portsPkgPath, "X11SessionBinding")
}

func (ts *taintScope) isAllowedPrivEscalationWrite(rc vetssa.ResolvedCall) bool {
	if ts.eng.pkgInfo.IsExternalTest || ts.eng.pkgInfo.Layer != vetutil.LayerCoreSSHNetPriv {
		return false
	}
	if rc.FuncObj == nil || rc.Recv == nil || len(rc.UserArgs) != 1 || ts.isTainted(rc.Recv) {
		return false
	}
	if !isAllowedPrivWriteMethod(rc.FuncObj) {
		return false
	}
	return tracesOnlyToSafePrivWriter(ts.eng.ssaInfo, rc.Recv, map[ssa.Value]bool{}, map[*ssa.Function]bool{})
}

func isAllowedPrivWriteMethod(fn *types.Func) bool {
	if fn == nil || fn.Name() != "Write" {
		return false
	}
	named, ok := secretfact.RecvNamedType(fn)
	return ok && (vetutil.IsPkgSymbol(named.Obj(), sshCryptoPkgPath, "Channel") ||
		vetutil.IsPkgSymbol(named.Obj(), "io", "Writer", "WriteCloser"))
}

func tracesOnlyToSafePrivWriter(s *buildssa.SSA, v ssa.Value, visiting map[ssa.Value]bool, seenFn map[*ssa.Function]bool) bool {
	v = vetssa.UnwrapInterface(v)
	if v == nil || visiting[v] {
		return false
	}
	visiting[v] = true
	defer delete(visiting, v)
	switch val := v.(type) {
	case *ssa.Parameter:
		return isSSHChannelType(val.Type())
	case *ssa.Extract:
		return tracePrivWriterCall(s, val.Tuple, val.Index, visiting, seenFn)
	case *ssa.Call:
		return tracePrivWriterCall(s, val, 0, visiting, seenFn)
	case *ssa.Phi:
		return allNonNilEdgesMatch(val.Edges, func(e ssa.Value) bool { return tracesOnlyToSafePrivWriter(s, e, visiting, seenFn) })
	case *ssa.FreeVar:
		origins := vetssa.TraceFreeVarOrigins(val)
		return len(origins) > 0 && !slices.ContainsFunc(origins, func(o ssa.Value) bool { return !tracesOnlyToSafePrivWriter(s, o, visiting, seenFn) })
	case *ssa.Alloc:
		vals, ok := collectCellStoreValues(val, map[ssa.Value]bool{})
		return ok && !slices.ContainsFunc(vals, func(sv ssa.Value) bool { return !tracesOnlyToSafePrivWriter(s, sv, visiting, seenFn) })
	case *ssa.UnOp:
		return val.Op == token.MUL && tracesOnlyToSafePrivWriter(s, val.X, visiting, seenFn)
	default:
		return false
	}
}

func tracePrivWriterCall(s *buildssa.SSA, callVal ssa.Value, retSlot int, visiting map[ssa.Value]bool, seenFn map[*ssa.Function]bool) bool {
	call, ok := callVal.(*ssa.Call)
	if !ok {
		return false
	}
	rc := vetssa.ResolveCall(s, call)
	if retSlot == 0 && isAllowedSSHPrivWriterCtor(rc.FuncObj) {
		return true
	}
	if rc.TargetFn != nil && len(rc.TargetFn.Blocks) > 0 {
		return samePkgReturnsMatch(rc.TargetFn, retSlot, seenFn, func(rv ssa.Value) bool {
			return tracesOnlyToSafePrivWriter(s, rv, visiting, seenFn)
		})
	}
	return false
}

func isAllowedSSHPrivWriterCtor(fn *types.Func) bool {
	named, ok := secretfact.RecvNamedType(fn)
	if !ok || fn == nil {
		return false
	}
	switch fn.Name() {
	case "StdinPipe":
		return vetutil.IsPkgSymbol(named.Obj(), sshCryptoPkgPath, "Session") ||
			vetutil.IsPkgSymbol(named.Obj(), portsPkgPath, "RemoteSession")
	case "OpenChannel":
		return vetutil.IsPkgSymbol(named.Obj(), sshCryptoPkgPath, "Client", "Conn")
	case "Accept":
		return vetutil.IsPkgSymbol(named.Obj(), sshCryptoPkgPath, "NewChannel")
	default:
		return false
	}
}

func isSSHChannelType(t types.Type) bool {
	if t == nil {
		return false
	}
	named, ok := types.Unalias(t).(*types.Named)
	return ok && vetutil.IsPkgSymbol(named.Obj(), sshCryptoPkgPath, "Channel")
}
