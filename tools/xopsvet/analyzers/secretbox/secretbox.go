// Package secretbox 实现 SecretBox 值持有边界、防擦除与明文消费白名单静态分析器。
package secretbox

import (
	"go/types"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/secretfact"
	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetssa"
	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/analysis/passes/inspect"
)

const (
	secretPkgPath = vetutil.ModulePrefix + "/core/domain/secret"
	secretBoxName = "SecretBox"
)

func NewAnalyzer(sf *analysis.Analyzer) *analysis.Analyzer {
	if sf == nil {
		sf = secretfact.NewAnalyzer()
	}
	return &analysis.Analyzer{
		Name:     "secretbox",
		Doc:      "检查 SecretBox 值持有类型边界、匿名嵌入、接口/泛型防擦除、汇点封禁及 Use 明文消费包白名单",
		Requires: []*analysis.Analyzer{inspect.Analyzer, buildssa.Analyzer, sf},
		Run:      func(pass *analysis.Pass) (any, error) { return run(pass, sf) },
	}
}

func run(pass *analysis.Pass, sf *analysis.Analyzer) (any, error) {
	if vetutil.IsSyntheticTestMain(pass) || pass.TypesInfo == nil {
		return nil, nil
	}
	pkgInfo := vetutil.ClassifyPass(pass)
	s := vetssa.PackageSSA(pass)
	facts, _ := pass.ResultOf[sf].(*secretfact.Result)

	restricted := checkTypeAndEmbeddingBan(pass, pkgInfo)
	handledMI := checkSSASinksAndRestrictedStores(pass, s, pkgInfo, restricted)
	checkSecretBoxErasure(pass, s, pkgInfo, handledMI)
	checkSecretUseWhitelist(pass, s, pkgInfo, facts)
	return nil, nil
}

func isSecretBoxValueType(t types.Type) bool {
	return vetutil.ContainsValueNamed(t, secretPkgPath, secretBoxName)
}

func isExactSecretBox(t types.Type) bool {
	named, ok := vetutil.UnwrapNamedType(t)
	return ok && vetutil.IsPkgSymbol(named.Obj(), secretPkgPath, secretBoxName)
}
