package failclosed

import (
	"go/ast"
	"go/types"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
)

const securityPkgPath = vetutil.ModulePrefix + "/core/domain/security"

// checkOperationBindingSpecs 拦截生产代码中构造 security.OperationBindingSpec 字面量时
// 同时显式设置 NodeID 与 PlanDigest/Endpoint 却遗漏有效 NodeIDs 的行为，
// 强制改用 plan.BindPlanTarget 或显式透传 TargetPolicyBinding.GateNodeIDs() 以防止非 22 端口/多用户/大写域名绕过 node_overrides。
func checkOperationBindingSpecs(pass *analysis.Pass) {
	pkgInfo := vetutil.ClassifyPass(pass)
	if pkgInfo.IsExternalTest || pkgInfo.Layer == vetutil.LayerCorePortsTCK || pkgInfo.Layer == vetutil.LayerCoreSim {
		return
	}
	vetutil.InspectorOf(pass).Preorder([]ast.Node{(*ast.CompositeLit)(nil)}, func(n ast.Node) {
		lit, ok := n.(*ast.CompositeLit)
		if !ok || len(lit.Elts) == 0 || vetutil.IsPosInTestFile(pass, lit.Pos()) {
			return
		}
		checkOperationBindingSpecLit(pass, lit)
	})
}

func checkOperationBindingSpecLit(pass *analysis.Pass, lit *ast.CompositeLit) {
	named, ok := vetutil.UnwrapNamedType(pass.TypesInfo.TypeOf(lit))
	if !ok || !isSecurityOperationBindingSpec(named) {
		return
	}
	var hasNodeID, hasNodeIDs, hasTargetMeta bool
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		id, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		switch id.Name {
		case "NodeID":
			hasNodeID = true
		case "NodeIDs":
			if !isNilExpr(pass.TypesInfo, kv.Value) {
				hasNodeIDs = true
			}
		case "Endpoint", "PlanDigest":
			hasTargetMeta = true
		}
	}
	if hasNodeID && hasTargetMeta && !hasNodeIDs {
		pass.ReportRangef(
			lit,
			"failclosed: 生产代码构造 security.OperationBindingSpec 同时设置 NodeID 与 PlanDigest/Endpoint 时不得遗漏 NodeIDs，请改用 plan.BindPlanTarget 或透传 TargetPolicyBinding.GateNodeIDs()",
		)
	}
}

func isSecurityOperationBindingSpec(named *types.Named) bool {
	if named == nil || named.Origin() == nil {
		return false
	}
	return vetutil.IsPkgSymbol(named.Origin().Obj(), securityPkgPath, "OperationBindingSpec")
}
