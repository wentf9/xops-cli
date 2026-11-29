// Package archbound 实现 XOps v2 三模块六边形架构依赖与边界检查分析器。
//
// 本分析器按单个 AST 源码文件粒度检查导入路径（区分生产文件与测试文件，
// 并跳过 go test 合成的 .test 入口包），同时在 go/types 与 go/ssa 层强制执行：
//   - core/domain/** 仅允许 29 个纯函数 stdlib、golang.org/x/text/unicode/norm 及子包专属白名单
//     （core/domain/option 独占 crypto/sha1；core/domain/secret 独占 runtime/secret 与 crypto/hmac），
//     并禁用 time 非确定性时钟符号；
//   - core/osfs 实施四层最小特权隔离：LayerCoreOSFS（精确 core/osfs）、LayerCoreOSFSWinPipe（精确 winpipe）与
//     LayerCoreOSFSUnixIPC（精确 unixipc）的 "net" 均须通过四道 fail-closed 符号防线；
//     其余 core/osfs/internal/**（LayerCoreOSFSInternal，含 osfsutil）默认零特权（0 外部库、禁 os/net/syscall/unsafe/reflect/filepath 等）；
//   - 全仓全部架构层的外部三方库与标准库导入均按 Fail-Closed 显式白名单/最小授权裁决（default: false）；
//   - core/conc 与 core/internal/foundation/{actor,trace} 零例外共享纯内存非 I/O stdlib 约束，
//     并全路径封死未登记 core/internal/foundation/* 子包；
//   - core/internal/mcpruntime 物理禁止引用 ports.OperatorReadFS；
//   - internal/i18n 纯内存词库叶层仅允许 embed 与纯内存标准库、go.yaml.in/yaml/v3 及 core/{domain,conc}；
//   - i18n 内部叶包（core/domain/i18n/internal/{textalg,errchain,corecatalog/*} 与
//     internal/i18n/internal/rootcatalog/**，含外置 *_test）严禁反向导入任何 XOps 仓内包或第三方库，
//     corecatalog 路由包仅允许导入 corecatalog/*，且 corecatalog/** 与 rootcatalog/** 生产代码仅允许导入 "slices"；
//   - ADR-018 迁移隔离层（LayerCmdMigrate / LayerMigrate / LayerMigrateVault）严格只出不进：
//     仅允许单向依赖 core/{domain,ports,osfs,conc}、internal/{i18n,host/**} 与受控同族层，全仓其余层一律禁止导入任意迁移层。
package archbound

import (
	"strconv"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/analysis/passes/inspect"
)

// NewAnalyzer 创建并返回 archbound 架构边界静态分析器实例。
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
	if pkgInfo.Layer == vetutil.LayerUnknown {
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
