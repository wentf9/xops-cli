package failclosed

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
)

func isEnumPermissiveExpr(info *types.Info, expr ast.Expr, permissiveVars map[*types.Var]bool) bool {
	if isEnumBoolConst(info, expr, true) || isEnumPermissiveVar(info, expr, permissiveVars) {
		return true
	}
	if lit := unwrapEnumCompositeLit(expr); lit != nil {
		return isEnumCompositePermissive(info, lit, permissiveVars)
	}
	if isEnumNonCallErrorValue(info, expr) || isEnumAlwaysErrorCall(info, expr) {
		return false
	}
	id := enumRightmostIdent(expr)
	return id != nil && isEnumPermissiveIdent(id.Name)
}

func isEnumCompositePermissive(info *types.Info, lit *ast.CompositeLit, permissiveVars map[*types.Var]bool) bool {
	for _, elt := range lit.Elts {
		if isEnumCompositeEltPermissive(info, elt, permissiveVars) {
			return true
		}
	}
	id := enumRightmostIdent(lit.Type)
	return lit.Type != nil && id != nil && isEnumPermissiveIdent(id.Name)
}

func isEnumCompositeEltPermissive(info *types.Info, elt ast.Expr, permissiveVars map[*types.Var]bool) bool {
	kv, ok := elt.(*ast.KeyValueExpr)
	if !ok {
		return isEnumPermissiveExpr(info, elt, permissiveVars)
	}
	if keyID, ok := ast.Unparen(kv.Key).(*ast.Ident); ok && isEnumFailClosedIdent(keyID.Name) {
		if isEnumBoolConst(info, kv.Value, true) {
			return false
		}
		if isEnumBoolConst(info, kv.Value, false) {
			return true
		}
	}
	return isEnumPermissiveExpr(info, kv.Value, permissiveVars)
}

func isEnumFailClosedValueExpr(info *types.Info, expr ast.Expr) bool {
	if isEnumNilIdent(info, expr) {
		return false
	}
	if isEnumBoolConst(info, expr, false) {
		return true
	}
	if lit := unwrapEnumCompositeLit(expr); lit != nil {
		if id := enumRightmostIdent(lit.Type); lit.Type != nil && id != nil && isEnumFailClosedIdent(id.Name) {
			return true
		}
	}
	id := enumRightmostIdent(expr)
	return id != nil && isEnumFailClosedIdent(id.Name)
}

func isEnumBoolConst(info *types.Info, expr ast.Expr, want bool) bool {
	if info == nil || expr == nil {
		return false
	}
	if tv, ok := info.Types[expr]; ok && tv.Value != nil && tv.Value.Kind() == constant.Bool {
		return constant.BoolVal(tv.Value) == want
	}
	id, ok := ast.Unparen(expr).(*ast.Ident)
	if !ok {
		return false
	}
	c, ok := info.Uses[id].(*types.Const)
	return ok && c.Val() != nil && c.Val().Kind() == constant.Bool && constant.BoolVal(c.Val()) == want
}

func isEnumPermissiveVar(info *types.Info, expr ast.Expr, permissiveVars map[*types.Var]bool) bool {
	id, ok := ast.Unparen(expr).(*ast.Ident)
	if !ok || info == nil || len(permissiveVars) == 0 {
		return false
	}
	v, ok := info.Uses[id].(*types.Var)
	return ok && permissiveVars[v]
}

func isEnumNilIdent(info *types.Info, expr ast.Expr) bool {
	cur := ast.Unparen(expr)
	id, ok := cur.(*ast.Ident)
	if !ok {
		return false
	}
	if info != nil {
		if obj := info.Uses[id]; obj != nil {
			_, isNil := obj.(*types.Nil)
			return isNil
		}
	}
	return id.Name == "nil"
}

func isEnumNonCallErrorValue(info *types.Info, expr ast.Expr) bool {
	if info == nil || expr == nil || isEnumNilIdent(info, expr) {
		return false
	}
	unwrapped := ast.Unparen(expr)
	if _, isCall := unwrapped.(*ast.CallExpr); isCall {
		return false
	}
	tv, ok := info.Types[unwrapped]
	return ok && tv.IsValue() && vetutil.ImplementsError(tv.Type)
}

func isEnumAlwaysErrorCall(info *types.Info, expr ast.Expr) bool {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok || info == nil {
		return false
	}
	obj := vetutil.ResolveCalledObject(info, call)
	return vetutil.IsPkgSymbol(obj, "errors", "New", "Join") || vetutil.IsPkgSymbol(obj, "fmt", "Errorf")
}

func unwrapEnumCompositeLit(expr ast.Expr) *ast.CompositeLit {
	cur := ast.Unparen(expr)
	if u, ok := cur.(*ast.UnaryExpr); ok && u.Op == token.AND {
		cur = ast.Unparen(u.X)
	}
	lit, _ := cur.(*ast.CompositeLit)
	return lit
}

func enumRightmostIdent(expr ast.Expr) *ast.Ident {
	for cur := ast.Unparen(expr); cur != nil; {
		switch e := cur.(type) {
		case *ast.Ident:
			return e
		case *ast.SelectorExpr:
			return e.Sel
		case *ast.UnaryExpr:
			if e.Op != token.AND {
				return nil
			}
			cur = ast.Unparen(e.X)
		case *ast.CompositeLit:
			cur = ast.Unparen(e.Type)
		case *ast.CallExpr:
			cur = ast.Unparen(e.Fun)
		case *ast.IndexExpr:
			cur = ast.Unparen(e.X)
		case *ast.IndexListExpr:
			cur = ast.Unparen(e.X)
		default:
			return nil
		}
	}
	return nil
}

func isEnumPermissiveIdent(name string) bool {
	tokens := vetutil.SplitIdentTokens(name)
	for i, tok := range tokens {
		if isEnumPermissiveToken(tok) && !vetutil.HasPrecedingNegation(tokens, i) {
			return true
		}
	}
	return false
}

func isEnumFailClosedIdent(name string) bool {
	tokens := vetutil.SplitIdentTokens(name)
	if isEnumPermissiveIdent(name) {
		return false
	}
	for i, tok := range tokens {
		if isEnumFailClosedToken(tok) || (isEnumPermissiveToken(tok) && vetutil.HasPrecedingNegation(tokens, i)) {
			return true
		}
	}
	return false
}

func isEnumPermissiveToken(tok string) bool {
	return slices.Contains([]string{"allow", "allowed", "permit", "permitted", "grant", "granted", "approve", "approved", "supported", "retry"}, tok)
}

func isEnumFailClosedToken(tok string) bool {
	return slices.Contains([]string{
		"deny", "denied", "reject", "rejected", "invalid", "unknown",
		"fail", "failed", "err", "error", "forbid", "forbidden", "closed", "disabled",
		"disallow", "disallowed", "block", "blocked", "halt", "halted",
		"revoke", "revoked", "unset", "refuse", "refused",
		"unapproved", "unauthorized", "unpermitted", "unsupported",
		"stop", "abort", "aborted", "locked", "uncertain",
	}, tok)
}

func resolveEnumLHSVar(info *types.Info, lhs []ast.Expr, idx int, isDef bool) *types.Var {
	if info == nil || idx >= len(lhs) {
		return nil
	}
	id, ok := ast.Unparen(lhs[idx]).(*ast.Ident)
	if !ok || id.Name == "_" {
		return nil
	}
	obj := info.Uses[id]
	if isDef {
		obj = info.Defs[id]
	}
	v, _ := obj.(*types.Var)
	return v
}

func enclosingFuncMeta(pass *analysis.Pass, target ast.Node) (ast.Node, string, *types.Signature) {
	enclosing := findEnclosingFuncNode(pass.Files, target)
	switch fn := enclosing.(type) {
	case *ast.FuncDecl:
		if obj := pass.TypesInfo.Defs[fn.Name]; obj != nil {
			sig, _ := obj.Type().(*types.Signature)
			return enclosing, fn.Name.Name, sig
		}
	case *ast.FuncLit:
		sig, _ := pass.TypesInfo.TypeOf(fn).(*types.Signature)
		return enclosing, "", sig
	}
	return enclosing, "", nil
}

func findEnclosingFuncNode(files []*ast.File, target ast.Node) ast.Node {
	var enclosing ast.Node
	for _, file := range files {
		if target.Pos() < file.Pos() || target.Pos() > file.End() {
			continue
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if n == nil || target.Pos() < n.Pos() || target.Pos() > n.End() {
				return false
			}
			switch n.(type) {
			case *ast.FuncDecl, *ast.FuncLit:
				enclosing = n
			}
			return true
		})
	}
	return enclosing
}
