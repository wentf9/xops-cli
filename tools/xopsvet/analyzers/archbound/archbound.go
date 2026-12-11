// Package archbound 实现三模块六边形架构依赖与符号边界静态分析器。
package archbound

import (
	"strconv"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/analysis/passes/inspect"
)

func NewAnalyzer() *analysis.Analyzer {
	return &analysis.Analyzer{
		Name: "archbound",
		Doc:  "检查 XOps v2 三模块单向依赖矩阵、domain 纯函数白名单、osfs 本地 net 四道防线及 mcpruntime 符号隔离",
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
	if !pkgInfo.IsXops {
		return nil, nil
	}
	if pkgInfo.Layer == vetutil.LayerUnknown {
		if len(pass.Files) > 0 {
			pass.ReportRangef(pass.Files[0].Name, "archbound: 未登记的仓内包路径 %q，请先在 tools/xopsvet 架构层清单登记", pkgInfo.BasePath)
		}
		return nil, nil
	}
	if isUnregisteredCoreLayer(pkgInfo.Layer) {
		if len(pass.Files) > 0 {
			pass.ReportRangef(pass.Files[0].Name, "archbound: 未登记的 core/ 包路径 %q，未在 RFC §2.1/§2.3 授权包清单内", pkgInfo.BasePath)
		}
		return nil, nil
	}
	checkFileImports(pass, pkgInfo)
	checkSymbolBoundaries(pass, pkgInfo)
	return nil, nil
}

func checkFileImports(pass *analysis.Pass, pkgInfo vetutil.PkgInfo) {
	for _, file := range pass.Files {
		isTest := pkgInfo.IsExternalTest || vetutil.IsTestFile(pass, file)
		for _, impSpec := range file.Imports {
			impPath, err := strconv.Unquote(impSpec.Path.Value)
			if err != nil {
				continue
			}
			if reason, ok := checkImportAllowed(pkgInfo, isTest, impPath); !ok {
				pass.ReportRangef(impSpec, "archbound: %s", reason)
			}
		}
	}
}
