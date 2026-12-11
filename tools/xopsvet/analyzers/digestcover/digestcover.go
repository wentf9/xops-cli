// Package digestcover 实现 //xops:canonicalhash 规范摘要全字段覆盖静态分析器。
package digestcover

import (
	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
)

func NewAnalyzer() *analysis.Analyzer {
	return &analysis.Analyzer{
		Name:     "digestcover",
		Doc:      "检查 //xops:canonicalhash 结构体的 WriteCanonical 全字段覆盖及 //xops:hash-exclude:<reason> 合法性",
		Requires: []*analysis.Analyzer{inspect.Analyzer},
		Run:      run,
	}
}

func run(pass *analysis.Pass) (any, error) {
	if vetutil.IsSyntheticTestMain(pass) {
		return nil, nil
	}
	if pass.TypesInfo == nil {
		return nil, nil
	}
	targets, writeMethods, funcDecls := collectTargetsAndFuncs(pass)
	for _, target := range targets {
		orig := target.named.Origin()
		checkTargetCoverage(pass, target, writeMethods[orig], funcDecls)
	}
	return nil, nil
}
