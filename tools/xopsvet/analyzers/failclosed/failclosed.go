// Package failclosed 实现错误吞噬、//xops:opaque 与 //xops:failclosed 静态分析器。
package failclosed

import (
	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
)

type opaqueTypeFact struct{}

func (*opaqueTypeFact) AFact() {}

func (*opaqueTypeFact) String() string { return "opaque" }

func NewAnalyzer() *analysis.Analyzer {
	return &analysis.Analyzer{
		Name:      "failclosed",
		Doc:       "检查局部 error 吞噬转 bool、包外 //xops:opaque 构造、//xops:failclosed 零值与枚举 switch 穷尽/极性不变量及 OperationBindingSpec 策略主体漏绑",
		Requires:  []*analysis.Analyzer{inspect.Analyzer},
		FactTypes: []analysis.Fact{(*opaqueTypeFact)(nil), (*failClosedEnumFact)(nil)},
		Run:       run,
	}
}

func run(pass *analysis.Pass) (any, error) {
	if vetutil.IsSyntheticTestMain(pass) {
		return nil, nil
	}
	if pass.TypesInfo == nil {
		return nil, nil
	}
	exportOpaqueFacts(pass)
	checkErrorSwallowing(pass)
	checkExternalOpaqueConstructions(pass)
	localEnums := checkFailClosedTypes(pass)
	checkFailClosedEnumSwitches(pass, localEnums)
	checkOperationBindingSpecs(pass)
	return nil, nil
}
