package seamguard

import (
	"go/ast"
	"go/types"
	"slices"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
)

func checkMethodSelectorUse(sel *types.Selection, selExpr *ast.SelectorExpr, isCallee bool, rules []SeamRule) []vetutil.Diag {
	fn, ok := sel.Obj().(*types.Func)
	if !ok || fn == nil {
		return nil
	}
	recvName := declaredRecvName(fn)
	if recvName == "" {
		return nil
	}
	pkgPath := vetutil.ObjectPkgPath(fn)
	diags := matchFieldRules(selExpr, pkgPath, recvName, fn.Name(), rules)
	// Also reject non-call method values/expressions (e.g. `fn := h.AppendLine`, `(T).AppendLine`)
	// for RuleKindCall rules so callers cannot bypass via indirect function values.
	if !isCallee && (sel.Kind() == types.MethodVal || sel.Kind() == types.MethodExpr) {
		for _, r := range rules {
			if r.Kind == RuleKindCall && r.ForbidMethodRef && matchesAnyTarget(r.Targets, pkgPath, recvName, fn.Name()) {
				diags = append(diags, newRuleDiag(selExpr, r))
			}
		}
	}
	return diags
}

func embeddedFieldName(expr ast.Expr) string {
	cur := ast.Unparen(expr)
	if star, ok := cur.(*ast.StarExpr); ok {
		cur = ast.Unparen(star.X)
	}
	if idx, ok := cur.(*ast.IndexExpr); ok {
		cur = ast.Unparen(idx.X)
	}
	if idxs, ok := cur.(*ast.IndexListExpr); ok {
		cur = ast.Unparen(idxs.X)
	}
	switch node := cur.(type) {
	case *ast.Ident:
		return node.Name
	case *ast.SelectorExpr:
		return node.Sel.Name
	default:
		return ""
	}
}

func checkInterfaceMethodDecl(info *types.Info, iface *ast.InterfaceType, rules []SeamRule) []vetutil.Diag {
	if iface == nil || iface.Methods == nil {
		return nil
	}
	var diags []vetutil.Diag
	for _, field := range iface.Methods.List {
		if len(field.Names) > 0 {
			for _, name := range field.Names {
				diags = append(diags, matchInterfaceMethodRules(name, name.Name, rules)...)
			}
			continue
		}
		diags = append(diags, checkEmbeddedInterfaceMethods(info, field.Type, rules)...)
	}
	return diags
}

func checkEmbeddedInterfaceMethods(info *types.Info, expr ast.Expr, rules []SeamRule) []vetutil.Diag {
	if info == nil || expr == nil {
		return nil
	}
	t := info.TypeOf(expr)
	if t == nil {
		return nil
	}
	iface, ok := types.Unalias(t).Underlying().(*types.Interface)
	if !ok {
		return nil
	}
	var diags []vetutil.Diag
	for i := range iface.NumMethods() {
		diags = append(diags, matchInterfaceMethodRules(expr, iface.Method(i).Name(), rules)...)
	}
	return diags
}

func matchInterfaceMethodRules(node ast.Node, methodName string, rules []SeamRule) []vetutil.Diag {
	var diags []vetutil.Diag
	for _, r := range rules {
		if r.Kind == RuleKindInterfaceMethod && slices.Contains(r.MethodNames, methodName) {
			diags = append(diags, newRuleDiag(node, r))
		}
	}
	return diags
}

func checkReturnSymbolNode(info *types.Info, ret *ast.ReturnStmt, rules []SeamRule) []vetutil.Diag {
	if ret == nil {
		return nil
	}
	return checkErrorExprList(info, ret.Results, rules)
}

func checkAssignErrorSymbolNode(info *types.Info, assign *ast.AssignStmt, rules []SeamRule) []vetutil.Diag {
	if assign == nil {
		return nil
	}
	return checkErrorExprList(info, assign.Rhs, rules)
}

func checkValueSpecErrorSymbolNode(info *types.Info, spec *ast.ValueSpec, rules []SeamRule) []vetutil.Diag {
	if spec == nil {
		return nil
	}
	return checkErrorExprList(info, spec.Values, rules)
}

func checkErrorExprList(info *types.Info, exprs []ast.Expr, rules []SeamRule) []vetutil.Diag {
	if info == nil || len(exprs) == 0 {
		return nil
	}
	retRules := filterRulesByKind(rules, RuleKindReturnSymbol)
	if len(retRules) == 0 {
		return nil
	}
	var diags []vetutil.Diag
	for _, res := range exprs {
		if !isErrorTypedExpr(info, res) {
			continue
		}
		diags = append(diags, inspectReturnErrorExpr(info, res, retRules)...)
	}
	return diags
}

func isVoidCall(info *types.Info, call *ast.CallExpr) bool {
	if info == nil || call == nil {
		return false
	}
	t := info.TypeOf(call)
	if t == nil {
		return true
	}
	tup, ok := t.(*types.Tuple)
	return ok && tup.Len() == 0
}

func isErrorTypedExpr(info *types.Info, expr ast.Expr) bool {
	return typeContainsError(info.TypeOf(expr), make(map[types.Type]bool), 0)
}

func typeContainsError(t types.Type, seen map[types.Type]bool, depth int) bool {
	if t == nil || depth > 8 || seen[t] {
		return false
	}
	seen[t] = true
	if vetutil.ImplementsError(t) {
		return true
	}
	switch u := types.Unalias(t).Underlying().(type) {
	case *types.Tuple:
		for i := range u.Len() {
			if typeContainsError(u.At(i).Type(), seen, depth+1) {
				return true
			}
		}
	case *types.Pointer:
		return typeContainsError(u.Elem(), seen, depth+1)
	case *types.Slice:
		return typeContainsError(u.Elem(), seen, depth+1)
	case *types.Array:
		return typeContainsError(u.Elem(), seen, depth+1)
	case *types.Map:
		return typeContainsError(u.Elem(), seen, depth+1)
	case *types.Chan:
		return typeContainsError(u.Elem(), seen, depth+1)
	case *types.Struct:
		for i := range u.NumFields() {
			if typeContainsError(u.Field(i).Type(), seen, depth+1) {
				return true
			}
		}
	}
	return false
}

func inspectReturnErrorExpr(info *types.Info, expr ast.Expr, rules []SeamRule) []vetutil.Diag {
	var diags []vetutil.Diag
	ast.Inspect(expr, func(n ast.Node) bool {
		if _, isFuncLit := n.(*ast.FuncLit); isFuncLit {
			return false
		}
		id, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		obj := info.Uses[id]
		if obj == nil {
			return true
		}
		pkgPath := vetutil.ObjectPkgPath(obj)
		for _, r := range rules {
			if matchesAnyTarget(r.Targets, pkgPath, "", obj.Name()) {
				diags = append(diags, newRuleDiag(id, r))
			}
		}
		return true
	})
	return diags
}
