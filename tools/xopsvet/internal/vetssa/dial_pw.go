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

// IsDialProd 判断当前位置是否位于 core/internal/sshnet/dial 的非外置测试生产源码文件中（正向 Fail-Closed：
// pass、Fset、源码位置或所在文件任一缺失时一律返回 false，杜绝空位置穿透）。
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

// CollectDialPasswordClosures 在 core/internal/sshnet/dial 的非外置测试生产源码文件中收集唯一流向
// golang.org/x/crypto/ssh.PasswordCallback 且签名严格匹配 func() (string, error) 的局部回调闭包集合，
// 供 secrettaint 与 linearlease 对称复用（ADR-018 M0-T2 受控窄模式）。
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

// EnclosingPasswordFunc 沿词法嵌套父链查找包含 fn 的 ssh.PasswordCallback 闭包（含 fn 自身）。
func EnclosingPasswordFunc(fn *ssa.Function, pwClosures map[*ssa.Function]bool) *ssa.Function {
	return EnclosingKIFunc(fn, pwClosures)
}

// HasPasswordCallbackSignature 严格校验无接收者、零参、非可变参函数签名与 ssh.PasswordCallback 回调一致：
// func() (string, error)（槽 0 必须为精确内置 string，槽 1 必须为内置 error 接口）。
func HasPasswordCallbackSignature(sig *types.Signature) bool {
	if sig == nil || sig.Recv() != nil || sig.Variadic() || sig.Results() == nil || sig.Results().Len() != 2 {
		return false
	}
	if sig.Params() != nil && sig.Params().Len() != 0 {
		return false
	}
	return IsExactBasicString(sig.Results().At(0).Type()) && vetutil.IsErrorInterfaceType(sig.Results().At(1).Type())
}

// IsDialPasswordReturn 判定返回指令是否位于 core/internal/sshnet/dial 生产文件合法 ssh.PasswordCallback 闭包内
// （供 secrettaint 与 linearlease 对称放行槽 0 返回局部 string 口令，同时严禁槽 1 error 染毒）。
func IsDialPasswordReturn(pass *analysis.Pass, pkgInfo vetutil.PkgInfo, fn *ssa.Function, ret *ssa.Return) bool {
	return IsDialProd(pass, pkgInfo, fn, ret) && fn != nil && ret != nil && len(ret.Results) == 2 && HasPasswordCallbackSignature(fn.Signature)
}

// IsDialPasswordStore 判定存储指令是否满足 ssh.PasswordCallback 窄消费模式全部 Fail-Closed 条件，
// 并返回供 pwFn 全量复审入种的直属 *ssa.Alloc 根集合：
//  1. 位于 core/internal/sshnet/dial 的非外置测试生产源码文件，且处于唯一流向 ssh.PasswordCallback 的 pwFn 内；
//  2. 写入值为精确内置 string（不可变字符串拷贝，绝不放行 []byte、*SecretBox 或自定义命名字符串类型）；
//  3. 写入目标为内层闭包捕获的 *ssa.FreeVar（指向精确 *string），其全部溯源根均为直接归属 pwFn 的局部 *ssa.Alloc，
//     且该局部 string 槽位在全闭包树中未发生任何取址逃逸。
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

// isUnescapedLocalStringCell 递归核验局部 string 栈槽 *ssa.Alloc 及全部嵌套捕获 FreeVar 未发生取址逃逸：
// 仅放行向该槽位直接写入 string、解引用读取、DebugRef 以及经 MakeClosure 绑定进入内层 FreeVar；
// 任何传入调用、指针转存或类型强转一律按 Fail-Closed 拒绝。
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
