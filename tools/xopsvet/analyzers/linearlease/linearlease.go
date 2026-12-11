// Package linearlease 实现禁裸 go 与 //xops:borrowed 线性借用零逃逸静态分析器。
package linearlease

import (
	"go/ast"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/secretfact"
	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetssa"
	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/analysis/passes/inspect"
)

type borrowedFuncFact struct {
	SyncClosure      bool
	CallbackBorrowed map[int][]int
	DirectBorrowed   []int
}

func (*borrowedFuncFact) AFact() {}

func (f *borrowedFuncFact) String() string {
	if f == nil {
		return ""
	}
	hasBorrowed := len(f.CallbackBorrowed) > 0 || len(f.DirectBorrowed) > 0
	switch {
	case f.SyncClosure && hasBorrowed:
		return "syncclosure,borrowed"
	case f.SyncClosure:
		return "syncclosure"
	case hasBorrowed:
		return "borrowed"
	default:
		return ""
	}
}

func NewAnalyzer(sf *analysis.Analyzer) *analysis.Analyzer {
	if sf == nil {
		sf = secretfact.NewAnalyzer()
	}
	return &analysis.Analyzer{
		Name:      "linearlease",
		Doc:       "检查白名单外裸 go 语句及 //xops:borrowed 闭包形参零逃逸（SSA 级显式契约）",
		FactTypes: []analysis.Fact{(*borrowedFuncFact)(nil)},
		Requires:  []*analysis.Analyzer{inspect.Analyzer, buildssa.Analyzer, sf},
		Run:       func(pass *analysis.Pass) (any, error) { return run(pass, sf) },
	}
}

func run(pass *analysis.Pass, sf *analysis.Analyzer) (any, error) {
	if vetutil.IsSyntheticTestMain(pass) || pass.TypesInfo == nil {
		return nil, nil
	}
	pkgInfo := vetutil.ClassifyPass(pass)
	if !vetutil.AllowBareGo(pkgInfo) {
		vetutil.InspectorOf(pass).Preorder([]ast.Node{(*ast.GoStmt)(nil)}, func(n ast.Node) {
			pass.ReportRangef(n, "linearlease: 白名单包 core/conc 之外禁止使用裸 go 语句，请使用 core/conc.Nursery")
		})
	}
	facts := collectAndExportFacts(pass)
	secretFacts, _ := pass.ResultOf[sf].(*secretfact.Result)
	analyzePackageLeases(pass, pkgInfo, vetssa.PackageSSA(pass), facts, secretFacts)
	return nil, nil
}
