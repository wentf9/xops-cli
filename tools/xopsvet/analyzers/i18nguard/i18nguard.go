package i18nguard

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
)

const (
	coreDomainI18nPkgPath = vetutil.ModulePrefix + "/core/domain/i18n"
	internalI18nPkgPath   = vetutil.ModulePrefix + "/internal/i18n"
)

func NewAnalyzer() *analysis.Analyzer {
	return &analysis.Analyzer{
		Name:     "i18nguard",
		Doc:      "全仓检查 i18n MessageID 强类型完整性、禁硬编码 CJK/全角标点、哨兵防吞噬与参数散文拦截，并在用户边界层（internal/entry/**、cmd/xops、cmd/xops-migrate、core/engine、internal/migrate/wizard）禁止裸错误构造绕过",
		Requires: []*analysis.Analyzer{inspect.Analyzer},
		Run:      run,
	}
}

func run(pass *analysis.Pass) (any, error) {
	if vetutil.IsSyntheticTestMain(pass) || pass.TypesInfo == nil {
		return nil, nil
	}
	pkgInfo := vetutil.ClassifyPass(pass)
	if isAlwaysSkippedPkg(pkgInfo) {
		return nil, nil
	}
	checkMessageIDIntegrity(pass, pkgInfo)
	checkRawErrorConstructions(pass, pkgInfo)
	checkCJKLiterals(pass)
	checkSentinelAndDetailGuards(pass)
	checkConstParamProse(pass)
	return nil, nil
}

func isAlwaysSkippedPkg(pkgInfo vetutil.PkgInfo) bool {
	return pkgInfo.IsExternalTest ||
		pkgInfo.Layer == vetutil.LayerCorePortsTCK ||
		pkgInfo.Layer == vetutil.LayerCoreSim ||
		pkgInfo.Layer == vetutil.LayerToolsXopsvet
}

func isMessageIDOwnerPkg(pkgPath string) bool {
	return isOwnedPkgWithoutInternal(pkgPath, coreDomainI18nPkgPath) ||
		isOwnedPkgWithoutInternal(pkgPath, internalI18nPkgPath)
}

func isOwnedPkgWithoutInternal(pkgPath, ownerPrefix string) bool {
	if pkgPath == ownerPrefix {
		return true
	}
	rel, ok := strings.CutPrefix(pkgPath, ownerPrefix+"/")
	if !ok || rel == "" {
		return false
	}
	return !slices.Contains(strings.Split(rel, "/"), "internal")
}

func matchPkgPrefix(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}
