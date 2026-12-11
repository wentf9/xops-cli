// Package sumexhaust 实现封闭和类型（sealed* 接口）穷尽性与 fail-closed default 静态分析器。
package sumexhaust

import (
	"go/ast"
	"go/types"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
)

type failClosedSumFact struct{}

func (*failClosedSumFact) AFact() {}

func (*failClosedSumFact) String() string { return "failclosedsum" }

func NewAnalyzer() *analysis.Analyzer {
	return &analysis.Analyzer{
		Name:      "sumexhaust",
		Doc:       "检查封闭和类型（sealed*() 接口）的 type switch 穷尽性及安全决策 fail-closed default 分支",
		Requires:  []*analysis.Analyzer{inspect.Analyzer},
		FactTypes: []analysis.Fact{(*failClosedSumFact)(nil)},
		Run:       run,
	}
}

func run(pass *analysis.Pass) (any, error) {
	if vetutil.IsSyntheticTestMain(pass) || pass.TypesInfo == nil {
		return nil, nil
	}
	localFailClosed := collectFailClosedFacts(pass)
	vetutil.InspectorOf(pass).Preorder([]ast.Node{(*ast.TypeSwitchStmt)(nil)}, func(n ast.Node) {
		if ts, ok := n.(*ast.TypeSwitchStmt); ok {
			checkTypeSwitch(pass, ts, localFailClosed)
		}
	})
	return nil, nil
}

func collectFailClosedFacts(pass *analysis.Pass) map[types.Object]bool {
	local := make(map[types.Object]bool)
	vetutil.ForEachTypeSpec(pass, func(_ *ast.File, gen *ast.GenDecl, ts *ast.TypeSpec) {
		if ts.Assign.IsValid() || !vetutil.TypeSpecHasDirective(gen, ts, vetutil.DirectiveFailClosed) {
			return
		}
		if obj := pass.TypesInfo.Defs[ts.Name]; obj != nil {
			if iface, ok := types.Unalias(obj.Type()).Underlying().(*types.Interface); ok && len(findSealedMethods(iface)) > 0 {
				local[obj] = true
				pass.ExportObjectFact(obj, &failClosedSumFact{})
			}
		}
	})
	return local
}
