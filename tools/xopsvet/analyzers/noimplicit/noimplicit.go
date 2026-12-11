// Package noimplicit 实现禁 init、包级可变 var、context.Value、//nolint 与 DTO 裸 Duration 静态分析器。
package noimplicit

import (
	"go/ast"
	"go/token"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/analysis/passes/inspect"
)

func NewAnalyzer() *analysis.Analyzer {
	return &analysis.Analyzer{
		Name: "noimplicit",
		Doc:  "检查并禁止 init()、可变包级 var、白名单外 context.WithValue/nolint、匿名接口断言及序列化 DTO 裸 time.Duration",
		Requires: []*analysis.Analyzer{
			inspect.Analyzer,
			buildssa.Analyzer,
		},
		Run: run,
	}
}

func run(pass *analysis.Pass) (any, error) {
	if vetutil.IsSyntheticTestMain(pass) {
		return nil, nil
	}
	pkgInfo := vetutil.ClassifyPass(pass)
	checkPackageDecls(pass, pkgInfo)
	checkContextAndAnonIfaces(pass, pkgInfo)
	checkNolintComments(pass, pkgInfo)
	checkDTOs(pass, pkgInfo)
	return nil, nil
}

func checkPackageDecls(pass *analysis.Pass, pkgInfo vetutil.PkgInfo) {
	vars := immutablePkgVars{
		sentinels: collectSentinelVars(pass),
		buildVars: collectBuildVars(pass, pkgInfo),
	}
	for _, file := range pass.Files {
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && d.Name != nil && d.Name.Name == "init" {
					pass.ReportRangef(d.Name, "noimplicit: 禁止定义 func init()")
				}
			case *ast.GenDecl:
				if d.Tok == token.VAR {
					checkPkgVarDecl(pass, d, vars)
				}
			}
		}
	}
	checkImmutableVarMutations(pass, vars)
}
