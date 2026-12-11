package seamguard

import (
	"go/ast"
	"go/types"
	"slices"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
)

func checkMethodSelectorUse(sel *types.Selection, selExpr *ast.SelectorExpr, rules []SeamRule) []vetutil.Diag {
	fn, ok := sel.Obj().(*types.Func)
	if !ok || fn == nil {
		return nil
	}
	recvName := declaredRecvName(fn)
	if recvName == "" {
		return nil
	}
	return matchFieldRules(selExpr, vetutil.ObjectPkgPath(fn), recvName, fn.Name(), rules)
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
