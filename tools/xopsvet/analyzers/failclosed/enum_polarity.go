package failclosed

import (
	"go/ast"
	"go/token"
	"go/types"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
)

type enumDefaultState struct {
	pass            *analysis.Pass
	sig             *types.Signature
	funcName        string
	typeName        string
	negBoolFunc     bool
	tagPreValidated bool
	permissiveVars  map[*types.Var]bool
}

func newEnumDefaultState(
	pass *analysis.Pass,
	enclosing ast.Node,
	sw *ast.SwitchStmt,
	funcName string,
	typeName string,
	baseTypeName string,
	sig *types.Signature,
) enumDefaultState {
	return enumDefaultState{
		pass:            pass,
		sig:             sig,
		funcName:        funcName,
		typeName:        typeName,
		negBoolFunc:     isNegativeBoolPredicateFunc(funcName, baseTypeName, sig),
		tagPreValidated: hasPrecedingTagIsValidGuard(enclosing, sw),
		permissiveVars:  make(map[*types.Var]bool),
	}
}

func checkEnumDefaultPolarity(
	pass *analysis.Pass,
	sw *ast.SwitchStmt,
	defaultClause *ast.CaseClause,
	typeName string,
	baseTypeName string,
) {
	enclosing, funcName, sig := enclosingFuncMeta(pass, sw)
	state := newEnumDefaultState(pass, enclosing, sw, funcName, typeName, baseTypeName, sig)
	inspectEnumDefaultStmts(defaultClause.Body, state, true)
}

func checkEnumFallthroughReturn(ret *ast.ReturnStmt, st enumDefaultState) bool {
	return checkEnumDefaultReturn(ret, st, true, false)
}

func isFailClosedFallthroughReturn(ret *ast.ReturnStmt, st enumDefaultState) bool {
	if len(ret.Results) == 0 {
		return false
	}
	if enumReturnsNonNilError(st.pass.TypesInfo, st.sig, ret.Results) {
		return true
	}
	if st.negBoolFunc && isSingleBoolConstReturn(st.pass.TypesInfo, ret.Results, true) {
		return true
	}
	for _, expr := range ret.Results {
		if isEnumFailClosedValueExpr(st.pass.TypesInfo, expr) {
			return true
		}
	}
	return false
}

func inspectEnumDefaultStmts(stmts []ast.Stmt, st enumDefaultState, topLevel bool) {
	hasPriorCall := false
	for _, s := range stmts {
		inspectEnumDefaultStmt(s, st, topLevel, hasPriorCall)
		if isNonTrivialCallStmt(s) {
			hasPriorCall = true
		}
	}
}

func isNonTrivialCallStmt(s ast.Stmt) bool {
	es, ok := s.(*ast.ExprStmt)
	if !ok {
		return false
	}
	_, isCall := ast.Unparen(es.X).(*ast.CallExpr)
	return isCall
}

func inspectEnumDefaultStmt(s ast.Stmt, st enumDefaultState, topLevel, hasPriorCall bool) {
	switch node := s.(type) {
	case *ast.ReturnStmt:
		checkEnumDefaultReturn(node, st, topLevel, hasPriorCall)
	case *ast.AssignStmt:
		checkEnumDefaultAssign(node, node.Lhs, node.Rhs, node.Tok == token.DEFINE, st)
	case *ast.DeclStmt:
		checkEnumDefaultDecl(node, st)
	case *ast.LabeledStmt:
		inspectEnumDefaultStmt(node.Stmt, st, topLevel, hasPriorCall)
	case *ast.BlockStmt:
		inspectEnumDefaultStmts(node.List, st, topLevel)
	case *ast.IfStmt:
		inspectEnumDefaultIf(node, st)
	case *ast.SwitchStmt:
		inspectEnumDefaultSwitch(node.Init, node.Body, st)
	case *ast.TypeSwitchStmt:
		inspectEnumDefaultSwitch(node.Init, node.Body, st)
	case *ast.ForStmt:
		inspectEnumDefaultLoop(node.Init, node.Body, st)
	case *ast.RangeStmt:
		inspectEnumDefaultLoop(nil, node.Body, st)
	}
}

func inspectEnumDefaultIf(ifNode *ast.IfStmt, st enumDefaultState) {
	if ifNode.Init != nil {
		inspectEnumDefaultStmt(ifNode.Init, st, false, false)
	}
	if ifNode.Body != nil {
		inspectEnumDefaultStmts(ifNode.Body.List, st, false)
	}
	switch el := ifNode.Else.(type) {
	case *ast.BlockStmt:
		inspectEnumDefaultStmts(el.List, st, false)
	case *ast.IfStmt:
		inspectEnumDefaultIf(el, st)
	}
}

func inspectEnumDefaultSwitch(initStmt ast.Stmt, body *ast.BlockStmt, st enumDefaultState) {
	if initStmt != nil {
		inspectEnumDefaultStmt(initStmt, st, false, false)
	}
	if body == nil {
		return
	}
	for _, s := range body.List {
		if cc, ok := s.(*ast.CaseClause); ok {
			inspectEnumDefaultStmts(cc.Body, st, false)
		}
	}
}

func inspectEnumDefaultLoop(initStmt ast.Stmt, body *ast.BlockStmt, st enumDefaultState) {
	if initStmt != nil {
		inspectEnumDefaultStmt(initStmt, st, false, false)
	}
	if body != nil {
		inspectEnumDefaultStmts(body.List, st, false)
	}
}

func checkEnumDefaultDecl(decl *ast.DeclStmt, st enumDefaultState) {
	gen, ok := decl.Decl.(*ast.GenDecl)
	if !ok || gen.Tok != token.VAR {
		return
	}
	for _, spec := range gen.Specs {
		if vs, ok := spec.(*ast.ValueSpec); ok && len(vs.Values) > 0 {
			checkEnumDefaultAssign(vs, vetutil.IdentSliceToExprs(vs.Names), vs.Values, true, st)
		}
	}
}

func checkEnumDefaultAssign(reportNode ast.Node, lhs, rhs []ast.Expr, isDef bool, st enumDefaultState) {
	reported := false
	for i, expr := range rhs {
		lhsVar := resolveEnumLHSVar(st.pass.TypesInfo, lhs, i, isDef)
		var lhsExpr ast.Expr
		if i < len(lhs) {
			lhsExpr = lhs[i]
		}
		if !isEnumPermissiveAssign(st.pass.TypesInfo, lhsExpr, expr, st.permissiveVars) {
			if lhsVar != nil {
				delete(st.permissiveVars, lhsVar)
			}
			continue
		}
		if lhsVar != nil {
			st.permissiveVars[lhsVar] = true
		}
		if !reported {
			st.pass.ReportRangef(reportNode, "failclosed: //xops:failclosed 枚举 %s 的 switch default 分支禁止赋值放行值（fail-open）", st.typeName)
			reported = true
		}
	}
}

func isEnumPermissiveAssign(info *types.Info, lhsExpr, rhsExpr ast.Expr, permissiveVars map[*types.Var]bool) bool {
	if lhsExpr != nil && isEnumBoolConst(info, rhsExpr, true) && isFailClosedLHSTarget(lhsExpr) {
		return false
	}
	return isEnumPermissiveExpr(info, rhsExpr, permissiveVars)
}

func isFailClosedLHSTarget(lhsExpr ast.Expr) bool {
	cur := ast.Unparen(lhsExpr)
	if idx, ok := cur.(*ast.IndexExpr); ok {
		cur = ast.Unparen(idx.X)
	}
	id := enumRightmostIdent(cur)
	return id != nil && isEnumFailClosedIdent(id.Name)
}

func checkEnumDefaultReturn(ret *ast.ReturnStmt, st enumDefaultState, topLevel, hasPriorCall bool) bool {
	if len(ret.Results) == 0 {
		if enumHasPermissiveNamedResult(st.sig, st.permissiveVars) {
			st.pass.ReportRangef(ret, "failclosed: //xops:failclosed 枚举 %s 的 switch default 分支禁止返回放行值（fail-open）", st.typeName)
			return true
		}
		return false
	}
	if enumReturnsNonNilError(st.pass.TypesInfo, st.sig, ret.Results) {
		return false
	}
	if st.negBoolFunc {
		if isSingleBoolConstReturn(st.pass.TypesInfo, ret.Results, false) {
			st.pass.ReportRangef(ret, "failclosed: //xops:failclosed 枚举 %s 的否定谓词 switch default 分支禁止返回 false（fail-open 黑名单），请改为正向白名单并在 default 返回 true", st.typeName)
			return true
		}
		return false
	}
	if st.tagPreValidated && isSingleBoolConstReturn(st.pass.TypesInfo, ret.Results, true) {
		return false
	}
	for _, expr := range ret.Results {
		if isEnumPermissiveExpr(st.pass.TypesInfo, expr, st.permissiveVars) {
			st.pass.ReportRangef(ret, "failclosed: //xops:failclosed 枚举 %s 的 switch default 分支禁止返回放行值（fail-open）", st.typeName)
			return true
		}
	}
	if topLevel && !hasPriorCall && enumReturnsBareNilError(st.pass.TypesInfo, st.sig, ret.Results) {
		st.pass.ReportRangef(ret, "failclosed: //xops:failclosed 枚举 %s 的 switch default 分支禁止返回 nil error 且无显式拒绝值", st.typeName)
		return true
	}
	return false
}

func isSingleBoolConstReturn(info *types.Info, results []ast.Expr, want bool) bool {
	return len(results) == 1 && isEnumBoolConst(info, results[0], want)
}

func enumReturnsNonNilError(info *types.Info, sig *types.Signature, results []ast.Expr) bool {
	if sig == nil || sig.Results() == nil {
		return false
	}
	if len(results) == 1 && sig.Results().Len() > 1 {
		return isMultiValueErrorCall(info, results[0])
	}
	if sig.Results().Len() != len(results) {
		return false
	}
	for i, expr := range results {
		if vetutil.IsErrorInterfaceType(sig.Results().At(i).Type()) && !isEnumNilIdent(info, expr) {
			return true
		}
	}
	return false
}

func isMultiValueErrorCall(info *types.Info, expr ast.Expr) bool {
	if info == nil || expr == nil {
		return false
	}
	tup, ok := info.TypeOf(expr).(*types.Tuple)
	if !ok || tup == nil {
		return false
	}
	for i := range tup.Len() {
		if vetutil.IsErrorInterfaceType(tup.At(i).Type()) {
			return true
		}
	}
	return false
}

func isNegativeBoolPredicateFunc(funcName, baseTypeName string, sig *types.Signature) bool {
	if sig == nil || sig.Results() == nil || sig.Results().Len() == 0 {
		return false
	}
	if !signatureHasBoolResult(sig) {
		return false
	}
	if funcName != "" && isEnumFailClosedIdent(funcName) {
		return true
	}
	if funcName != "" && (isEnumPermissiveIdent(funcName) || isPositivePredicateIdent(funcName)) {
		return false
	}
	return baseTypeName != "" && isStopActionTypeName(baseTypeName)
}

func isPositivePredicateIdent(name string) bool {
	tokens := vetutil.SplitIdentTokens(name)
	for i, tok := range tokens {
		if (tok == "valid" || tok == "ok" || tok == "enabled" || tok == "active") && !vetutil.HasPrecedingNegation(tokens, i) {
			return true
		}
	}
	return false
}

func isStopActionTypeName(name string) bool {
	for _, tok := range vetutil.SplitIdentTokens(name) {
		if tok == "stop" || tok == "halt" || tok == "abort" {
			return true
		}
	}
	return false
}

func signatureHasBoolResult(sig *types.Signature) bool {
	for i := range sig.Results().Len() {
		if b, ok := types.Unalias(sig.Results().At(i).Type()).Underlying().(*types.Basic); ok && b.Kind() == types.Bool {
			return true
		}
	}
	return false
}

func hasPrecedingTagIsValidGuard(enclosing ast.Node, sw *ast.SwitchStmt) bool {
	if enclosing == nil || sw == nil {
		return false
	}
	tagText := simpleExprPath(sw.Tag)
	if tagText == "" {
		return false
	}
	found := false
	ast.Inspect(enclosing, func(n ast.Node) bool {
		if found || n == nil || n.Pos() >= sw.Pos() {
			return false
		}
		if isIsValidCallOnPath(n, tagText) {
			found = true
			return false
		}
		return true
	})
	return found
}

func isIsValidCallOnPath(n ast.Node, tagText string) bool {
	call, ok := n.(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return false
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "IsValid" && simpleExprPath(sel.X) == tagText
}

func simpleExprPath(expr ast.Expr) string {
	switch e := ast.Unparen(expr).(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		base := simpleExprPath(e.X)
		if base == "" {
			return ""
		}
		return base + "." + e.Sel.Name
	default:
		return ""
	}
}

func enumHasPermissiveNamedResult(sig *types.Signature, permissiveVars map[*types.Var]bool) bool {
	if sig == nil || sig.Results() == nil || len(permissiveVars) == 0 {
		return false
	}
	for i := range sig.Results().Len() {
		if rv := sig.Results().At(i); rv != nil && permissiveVars[rv] {
			return true
		}
	}
	return false
}

func enumReturnsBareNilError(info *types.Info, sig *types.Signature, results []ast.Expr) bool {
	if sig == nil || sig.Results() == nil || sig.Results().Len() != len(results) {
		return false
	}
	hasNilErr, hasReject := false, false
	for i := range results {
		if vetutil.IsErrorInterfaceType(sig.Results().At(i).Type()) {
			hasNilErr = hasNilErr || isEnumNilIdent(info, results[i])
		} else if isEnumFailClosedValueExpr(info, results[i]) {
			hasReject = true
		}
	}
	return hasNilErr && !hasReject
}
