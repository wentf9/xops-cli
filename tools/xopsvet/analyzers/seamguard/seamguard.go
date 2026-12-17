// Package seamguard 静态拦截绕过规范接缝的调用、符号/字段、裸 ANSI 与禁止接口方法。
package seamguard

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
)

func NewAnalyzer() *analysis.Analyzer {
	return newAnalyzerWithRules(defaultRules())
}

func newAnalyzerWithRules(rules []SeamRule) *analysis.Analyzer {
	cloned := slices.Clone(rules)
	return &analysis.Analyzer{
		Name: "seamguard",
		Doc:  "检查生产代码是否绕过单一规范接缝调用底层接口、禁止符号/字段、裸 ANSI 或禁止接口方法",
		Run: func(pass *analysis.Pass) (any, error) {
			return runWithRules(pass, cloned)
		},
	}
}

func runWithRules(pass *analysis.Pass, rules []SeamRule) (any, error) {
	if pass == nil || pass.TypesInfo == nil || vetutil.IsSyntheticTestMain(pass) {
		return nil, nil
	}
	pkgInfo := vetutil.ClassifyPass(pass)
	if !pkgInfo.IsXops || pkgInfo.IsExternalTest || pkgInfo.Layer == vetutil.LayerToolsXopsvet {
		return nil, nil
	}
	relPkg := relativeRepoPkg(pkgInfo.BasePath)
	active := filterApplicableRules(rules, relPkg)
	if len(active) == 0 {
		return nil, nil
	}
	var diags []vetutil.Diag
	for _, file := range pass.Files {
		if vetutil.IsTestFile(pass, file) {
			continue
		}
		diags = append(diags, inspectFile(pass.TypesInfo, file, pkgInfo.BasePath, active)...)
	}
	vetutil.ReportSortedDedup(pass, diags, false)
	return nil, nil
}

func relativeRepoPkg(basePath string) string {
	return strings.TrimPrefix(strings.TrimPrefix(basePath, vetutil.ModulePrefix), "/")
}

func filterApplicableRules(rules []SeamRule, relPkg string) []SeamRule {
	var out []SeamRule
	for _, r := range rules {
		if !r.Active {
			continue
		}
		if len(r.CallerScope) > 0 && !matchesAnyPkgPrefix(relPkg, r.CallerScope) {
			continue
		}
		if matchesAnyPkgPrefix(relPkg, r.AllowPkgs) {
			continue
		}
		out = append(out, r)
	}
	return out
}

func matchesAnyPkgPrefix(relPkg string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if matchPkgPrefix(relPkg, prefix) {
			return true
		}
	}
	return false
}

func matchPkgPrefix(relPkg, prefix string) bool {
	p := strings.TrimSuffix(prefix, "/")
	if p == "" {
		return false
	}
	return relPkg == p || strings.HasPrefix(relPkg, p+"/")
}

func inspectFile(info *types.Info, file *ast.File, currentPkgPath string, rules []SeamRule) []vetutil.Diag {
	var diags []vetutil.Diag
	callFuns := make(map[ast.Expr]struct{})
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			callFuns[ast.Unparen(node.Fun)] = struct{}{}
			diags = append(diags, checkCallNode(info, node, rules)...)
		case *ast.Ident:
			diags = append(diags, checkIdentUseNode(info, node, rules)...)
		case *ast.SelectorExpr:
			_, isCallee := callFuns[node]
			diags = append(diags, checkFieldSelectorNode(info, node, isCallee, rules)...)
		case *ast.CompositeLit:
			diags = append(diags, checkCompositeLitFields(info, node, rules)...)
		case *ast.TypeSpec:
			diags = append(diags, checkStructFieldDecl(node, currentPkgPath, rules)...)
		case *ast.InterfaceType:
			diags = append(diags, checkInterfaceMethodDecl(info, node, rules)...)
		case *ast.ReturnStmt:
			diags = append(diags, checkReturnSymbolNode(info, node, rules)...)
		case *ast.AssignStmt:
			diags = append(diags, checkAssignErrorSymbolNode(info, node, rules)...)
		case *ast.ValueSpec:
			diags = append(diags, checkValueSpecErrorSymbolNode(info, node, rules)...)
		case *ast.SendStmt:
			diags = append(diags, checkErrorExprList(info, []ast.Expr{node.Value}, rules)...)
		case *ast.ExprStmt:
			if call, ok := ast.Unparen(node.X).(*ast.CallExpr); ok && isVoidCall(info, call) {
				diags = append(diags, checkErrorExprList(info, call.Args, rules)...)
			}
		}
		return true
	})
	if sgrRules := filterRulesByKind(rules, RuleKindRawANSISGR); len(sgrRules) > 0 {
		diags = append(diags, inspectRawANSISGR(info, file, sgrRules)...)
	}
	return diags
}

func checkCallNode(info *types.Info, call *ast.CallExpr, rules []SeamRule) []vetutil.Diag {
	obj := vetutil.ResolveCalledObject(info, call)
	fn, ok := obj.(*types.Func)
	if !ok || fn == nil {
		return nil
	}
	pkgPath := vetutil.ObjectPkgPath(fn)
	recvName := declaredRecvName(fn)
	var diags []vetutil.Diag
	for _, r := range rules {
		if callMatchesRule(info, call, pkgPath, recvName, fn.Name(), r) {
			diags = append(diags, newRuleDiag(call, r))
		}
	}
	return diags
}

func callMatchesRule(info *types.Info, call *ast.CallExpr, pkgPath, recvName, fnName string, r SeamRule) bool {
	switch r.Kind {
	case RuleKindCall:
		return matchesAnyTarget(r.Targets, pkgPath, recvName, fnName)
	case RuleKindCallArgPrefix:
		return matchesAnyTarget(r.Targets, pkgPath, recvName, fnName) &&
			callArgHasForbiddenPrefix(info, call, r.ArgIndex, r.ArgPrefixes)
	case RuleKindCallArgExact:
		return matchesAnyTarget(r.Targets, pkgPath, recvName, fnName) &&
			callArgMatchesExact(info, call, r.ArgIndex, r.ArgExactValues)
	default:
		return false
	}
}

func checkIdentUseNode(info *types.Info, id *ast.Ident, rules []SeamRule) []vetutil.Diag {
	obj := info.Uses[id]
	if obj == nil {
		return nil
	}
	if v, ok := obj.(*types.Var); ok && v.IsField() {
		return nil
	}
	if fn, ok := obj.(*types.Func); ok && declaredRecvName(fn) != "" {
		return nil
	}
	pkgPath := vetutil.ObjectPkgPath(obj)
	var diags []vetutil.Diag
	for _, r := range rules {
		if r.Kind == RuleKindSymbolUse && matchesAnyTarget(r.Targets, pkgPath, "", obj.Name()) {
			diags = append(diags, newRuleDiag(id, r))
		}
	}
	return diags
}

func checkFieldSelectorNode(info *types.Info, selExpr *ast.SelectorExpr, isCallee bool, rules []SeamRule) []vetutil.Diag {
	sel := info.Selections[selExpr]
	if sel == nil {
		return nil
	}
	if _, ok := sel.Obj().(*types.Func); ok {
		return checkMethodSelectorUse(sel, selExpr, isCallee, rules)
	}
	v, ok := sel.Obj().(*types.Var)
	if !ok || !v.IsField() {
		return nil
	}
	ownerPkg, ownerType := fieldOwner(sel)
	if ownerPkg == "" {
		ownerPkg = vetutil.ObjectPkgPath(v)
	}
	return matchFieldRules(selExpr, ownerPkg, ownerType, v.Name(), rules)
}

func fieldOwner(sel *types.Selection) (string, string) {
	cur := sel.Recv()
	idx := sel.Index()
	for i := 0; i < len(idx)-1; i++ {
		st := vetutil.UnwrapStructType(cur)
		if st == nil || idx[i] >= st.NumFields() {
			break
		}
		cur = st.Field(idx[i]).Type()
	}
	return unwrapNamedOwner(cur)
}

func checkCompositeLitFields(info *types.Info, lit *ast.CompositeLit, rules []SeamRule) []vetutil.Diag {
	ownerPkg, ownerType := unwrapNamedOwner(info.TypeOf(lit))
	if ownerType == "" {
		return nil
	}
	var diags []vetutil.Diag
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		keyID, ok := ast.Unparen(kv.Key).(*ast.Ident)
		if !ok {
			continue
		}
		v, ok := info.Uses[keyID].(*types.Var)
		if !ok || !v.IsField() {
			continue
		}
		diags = append(diags, matchFieldRules(kv, ownerPkg, ownerType, v.Name(), rules)...)
	}
	return diags
}

func checkStructFieldDecl(ts *ast.TypeSpec, currentPkgPath string, rules []SeamRule) []vetutil.Diag {
	st, ok := ts.Type.(*ast.StructType)
	if !ok || st.Fields == nil {
		return nil
	}
	var diags []vetutil.Diag
	for _, f := range st.Fields.List {
		if len(f.Names) == 0 {
			if embName := embeddedFieldName(f.Type); embName != "" {
				diags = append(diags, matchFieldRules(f.Type, currentPkgPath, ts.Name.Name, embName, rules)...)
			}
			continue
		}
		for _, name := range f.Names {
			diags = append(diags, matchFieldRules(name, currentPkgPath, ts.Name.Name, name.Name, rules)...)
		}
	}
	return diags
}

func matchFieldRules(node ast.Node, ownerPkg, ownerType, fieldName string, rules []SeamRule) []vetutil.Diag {
	var diags []vetutil.Diag
	for _, r := range rules {
		if r.Kind != RuleKindSymbolUse {
			continue
		}
		if matchesAnyTarget(r.Targets, ownerPkg, ownerType, fieldName) {
			diags = append(diags, newRuleDiag(node, r))
		}
	}
	return diags
}

func declaredRecvName(fn *types.Func) string {
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig == nil || sig.Recv() == nil {
		return ""
	}
	_, name := unwrapNamedOwner(sig.Recv().Type())
	return name
}

func unwrapNamedOwner(t types.Type) (pkgPath, typeName string) {
	named, ok := vetutil.UnwrapNamedType(t)
	if !ok || named.Origin() == nil || named.Origin().Obj() == nil {
		return "", ""
	}
	obj := named.Origin().Obj()
	return vetutil.ObjectPkgPath(obj), obj.Name()
}

func matchesAnyTarget(targets []SymbolTarget, pkgPath, recvName, symName string) bool {
	for _, t := range targets {
		if t.PkgPath != pkgPath {
			continue
		}
		if t.Receiver != "*" && t.Receiver != recvName {
			continue
		}
		if slices.Contains(t.Names, symName) {
			return true
		}
	}
	return false
}

func callArgHasForbiddenPrefix(info *types.Info, call *ast.CallExpr, argIdx int, prefixes []string) bool {
	if argIdx < 0 || argIdx >= len(call.Args) || len(prefixes) == 0 {
		return false
	}
	bin, ok := ast.Unparen(call.Args[argIdx]).(*ast.BinaryExpr)
	if !ok || bin.Op != token.ADD {
		return false
	}
	leftText, ok := leftmostConstString(info, bin)
	if !ok {
		return false
	}
	for _, prefix := range prefixes {
		if strings.HasPrefix(leftText, prefix) {
			return true
		}
	}
	return false
}

func leftmostConstString(info *types.Info, bin *ast.BinaryExpr) (string, bool) {
	cur := ast.Unparen(bin.X)
	for {
		sub, ok := cur.(*ast.BinaryExpr)
		if !ok || sub.Op != token.ADD {
			break
		}
		cur = ast.Unparen(sub.X)
	}
	return constStringValue(info, cur)
}

func callArgMatchesExact(info *types.Info, call *ast.CallExpr, argIdx int, exactValues []string) bool {
	if argIdx < 0 || argIdx >= len(call.Args) || len(exactValues) == 0 {
		return false
	}
	val, ok := constStringValue(info, call.Args[argIdx])
	if !ok {
		return false
	}
	for _, want := range exactValues {
		if strings.EqualFold(val, want) {
			return true
		}
	}
	return false
}

func constStringValue(info *types.Info, expr ast.Expr) (string, bool) {
	if info == nil || expr == nil {
		return "", false
	}
	tv, ok := info.Types[ast.Unparen(expr)]
	if !ok || tv.Value == nil || tv.Value.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(tv.Value), true
}

func filterRulesByKind(rules []SeamRule, kind RuleKind) []SeamRule {
	var out []SeamRule
	for _, r := range rules {
		if r.Kind == kind {
			out = append(out, r)
		}
	}
	return out
}

func inspectRawANSISGR(info *types.Info, file *ast.File, rules []SeamRule) []vetutil.Diag {
	var diags []vetutil.Diag
	ast.Inspect(file, func(n ast.Node) bool {
		return visitRawANSISGRNode(info, n, rules, &diags)
	})
	return diags
}

func visitRawANSISGRNode(info *types.Info, n ast.Node, rules []SeamRule, diags *[]vetutil.Diag) bool {
	switch node := n.(type) {
	case *ast.ImportSpec:
		return false
	case *ast.ValueSpec:
		*diags = append(*diags, checkConstValueSpecSGR(info, node, rules)...)
	case *ast.BinaryExpr:
		return checkConstBinarySGR(info, node, rules, diags)
	case *ast.CallExpr:
		if hasConstANSISGR(info, node) {
			*diags = appendRuleDiags(*diags, node, rules)
			return false
		}
	case *ast.SelectorExpr:
		if hasConstANSISGR(info, node) {
			*diags = appendRuleDiags(*diags, node, rules)
			return false
		}
	case *ast.BasicLit:
		if node.Kind == token.STRING && hasConstANSISGR(info, node) {
			*diags = appendRuleDiags(*diags, node, rules)
		}
		return false
	}
	return true
}

func checkConstValueSpecSGR(info *types.Info, spec *ast.ValueSpec, rules []SeamRule) []vetutil.Diag {
	var diags []vetutil.Diag
	for _, valExpr := range spec.Values {
		unwrapped := ast.Unparen(valExpr)
		if _, ok := unwrapped.(*ast.Ident); ok && hasConstANSISGR(info, unwrapped) {
			diags = appendRuleDiags(diags, unwrapped, rules)
		}
	}
	return diags
}

func checkConstBinarySGR(info *types.Info, bin *ast.BinaryExpr, rules []SeamRule, diags *[]vetutil.Diag) bool {
	val, ok := constStringValue(info, bin)
	if !ok {
		return true
	}
	if containsANSISGR(val) {
		*diags = appendRuleDiags(*diags, bin, rules)
	}
	return false
}

func hasConstANSISGR(info *types.Info, expr ast.Expr) bool {
	val, ok := constStringValue(info, expr)
	return ok && containsANSISGR(val)
}

func appendRuleDiags(diags []vetutil.Diag, node ast.Node, rules []SeamRule) []vetutil.Diag {
	for _, r := range rules {
		diags = append(diags, newRuleDiag(node, r))
	}
	return diags
}

func containsANSISGR(s string) bool {
	for i := 0; i+2 < len(s); i++ {
		if s[i] != 0x1b || s[i+1] != '[' {
			continue
		}
		j := skipSGRParams(s, i+2)
		if j < len(s) && s[j] == 'm' {
			return true
		}
		i = j - 1
	}
	return false
}

func skipSGRParams(s string, start int) int {
	j := start
	for j < len(s) && ((s[j] >= '0' && s[j] <= '9') || s[j] == ';' || s[j] == ':') {
		j++
	}
	return j
}

func newRuleDiag(node ast.Node, rule SeamRule) vetutil.Diag {
	return vetutil.Diag{
		Pos: node.Pos(),
		End: node.End(),
		Msg: fmt.Sprintf("seamguard[%s]: %s（规范入口：%s）", rule.ID, rule.Diagnostic, rule.CanonicalAPI),
	}
}
