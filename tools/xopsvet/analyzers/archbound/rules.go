package archbound

import (
	"fmt"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
)

// checkImportAllowed 按单个文件是否为测试源码分别核验导入路径：
// 测试文件额外放行 testing、外置 *_test 对被测主包的反向导入，以及授权层的 sim/tck，
// 但同包生产代码与测试文件仍受所属层级（如 core/domain/**、conc/actor/trace 纯非 I/O）约束。
func checkImportAllowed(src vetutil.PkgInfo, isTest bool, impPath string) (string, bool) {
	if impPath == "C" {
		return "禁止导入 cgo 伪包 \"C\"", false
	}
	if isTest && isCommonTestImportAllowed(src, impPath) {
		return "", true
	}
	if vetutil.IsStdlibImport(impPath) {
		return checkStdlibImport(src, isTest, impPath)
	}
	dst := vetutil.ClassifyPackage(impPath)
	if !dst.IsXops {
		return checkExternalImport(src, isTest, impPath)
	}
	return checkInternalImport(src, dst, impPath)
}

func isCommonTestImportAllowed(src vetutil.PkgInfo, impPath string) bool {
	if isUnregisteredCoreLayer(src.Layer) {
		return false
	}
	if impPath == "testing" || strings.HasPrefix(impPath, "testing/") || (src.IsExternalTest && impPath == src.BasePath) {
		return true
	}
	if src.Layer != vetutil.LayerCoreDomain && !isI18nInternalSubpkg(src.BasePath) && !isUnregisteredCoreLayer(src.Layer) &&
		(impPath == vetutil.ModulePrefix+"/core/conc" || impPath == "go.uber.org/goleak") {
		return true
	}
	if impPath == vetutil.ModulePrefix+"/core/internal/sim" {
		return vetutil.IsCoreLayer(src.Layer) && src.Layer != vetutil.LayerCoreDomain &&
			src.Layer != vetutil.LayerCoreConc && !isUnregisteredCoreLayer(src.Layer)
	}
	return (isSSHNetLayer(src.Layer) || isHostLayer(src.Layer) || src.Layer == vetutil.LayerCoreOSFS || src.Layer == vetutil.LayerCoreSim) &&
		impPath == vetutil.ModulePrefix+"/core/ports/tck"
}

func isUnregisteredCoreLayer(layer vetutil.Layer) bool {
	return layer == vetutil.LayerCoreOther || layer == vetutil.LayerCoreFoundationOther
}

func matchBasePrefix(basePath, prefix string) bool {
	return basePath == prefix || strings.HasPrefix(basePath, prefix+"/")
}

const (
	coreDomainI18nPrefix    = vetutil.ModulePrefix + "/core/domain/i18n"
	coreDomainI18nIntPrefix = coreDomainI18nPrefix + "/internal"
	coreCatalogPrefix       = coreDomainI18nIntPrefix + "/corecatalog"
	internalI18nPrefix      = vetutil.ModulePrefix + "/internal/i18n"
	internalI18nIntPrefix   = internalI18nPrefix + "/internal"
	rootCatalogPrefix       = internalI18nIntPrefix + "/rootcatalog"
)

func isI18nInternalSubpkg(basePath string) bool {
	return matchBasePrefix(basePath, coreDomainI18nIntPrefix) || matchBasePrefix(basePath, internalI18nIntPrefix)
}

func checkInternalImport(src, dst vetutil.PkgInfo, impPath string) (string, bool) {
	if reason, allowed, handled := checkI18nInternalSubpkgImport(src, dst, impPath); handled {
		return reason, allowed
	}
	if matchBasePrefix(src.BasePath, coreDomainI18nPrefix) && !matchBasePrefix(dst.BasePath, coreDomainI18nPrefix) {
		return fmt.Sprintf("core/domain/i18n 为绝对叶包，禁止导入同层或其他仓内包 %q", impPath), false
	}
	if isInternalLayerAllowed(src.Layer, dst.Layer) {
		return "", true
	}
	if src.Layer == vetutil.LayerCoreOther {
		return fmt.Sprintf("未知 core/ 包路径 %q，未在 RFC §2.1/§2.3 授权包清单内", src.BasePath), false
	}
	if src.Layer == vetutil.LayerCoreFoundationOther {
		return fmt.Sprintf("未登记 core/internal/foundation 子包 %q，未在 RFC §2.1/§2.3 授权包清单内", src.BasePath), false
	}
	return fmt.Sprintf("架构边界违规：当前层禁止导入 %q", impPath), false
}

// checkI18nInternalSubpkgImport 锁死 i18n 内部包单向无环 DAG：
//   - core/domain/i18n/internal/corecatalog 路由包仅允许导入其直属叶分片 corecatalog/*；
//   - core/domain/i18n/internal/{textalg,errchain,corecatalog/*} 及 internal/i18n/internal/rootcatalog/**
//     （含外置 *_test，不含 isCommonTestImportAllowed 已放行的直接被测 src.BasePath）均严禁导入任何 XOps 仓内包。
func checkI18nInternalSubpkgImport(src, dst vetutil.PkgInfo, impPath string) (string, bool, bool) {
	if src.BasePath == coreCatalogPrefix {
		if strings.HasPrefix(dst.BasePath, coreCatalogPrefix+"/") {
			return "", true, true
		}
		return fmt.Sprintf("core/domain/i18n/internal/corecatalog 路由包仅允许导入子分片 corecatalog/*，禁止导入 %q", impPath), false, true
	}
	if isI18nInternalSubpkg(src.BasePath) {
		return fmt.Sprintf("i18n 内部叶包 %q 禁止导入任何 XOps 仓内包 %q", src.BasePath, impPath), false, true
	}
	return "", false, false
}

// isInternalLayerAllowed 按 ADR-001 / RFC v2.3.3 §2.3 单向依赖矩阵裁决仓内包间导入合法性。
func isInternalLayerAllowed(src, dst vetutil.Layer) bool {
	if dst == vetutil.LayerUnknown || isUnregisteredCoreLayer(dst) {
		return false
	}
	return isCoreBasicLayerAllowed(src, dst) || isCoreRuntimeOrRootLayerAllowed(src, dst)
}

func isCoreBasicLayerAllowed(src, dst vetutil.Layer) bool {
	switch src {
	case vetutil.LayerCoreDomain, vetutil.LayerCoreConc:
		return dst == src
	case vetutil.LayerCorePorts, vetutil.LayerCoreEvents, vetutil.LayerCoreFoundationTrace:
		return dst == vetutil.LayerCoreDomain || dst == src
	case vetutil.LayerCorePortsTCK:
		return slices.Contains([]vetutil.Layer{vetutil.LayerCoreDomain, vetutil.LayerCorePorts, vetutil.LayerCorePortsTCK, vetutil.LayerCoreConc}, dst)
	case vetutil.LayerCoreOSFS:
		return slices.Contains([]vetutil.Layer{
			vetutil.LayerCoreDomain, vetutil.LayerCorePorts,
			vetutil.LayerCoreOSFS, vetutil.LayerCoreOSFSWinPipe, vetutil.LayerCoreOSFSUnixIPC, vetutil.LayerCoreOSFSInternal,
		}, dst)
	case vetutil.LayerCoreOSFSWinPipe:
		return dst == vetutil.LayerCoreOSFSWinPipe
	case vetutil.LayerCoreOSFSUnixIPC:
		return dst == vetutil.LayerCoreDomain || dst == vetutil.LayerCorePorts || dst == vetutil.LayerCoreOSFSUnixIPC
	case vetutil.LayerCoreOSFSInternal:
		return dst == vetutil.LayerCoreDomain || dst == vetutil.LayerCorePorts || dst == vetutil.LayerCoreOSFSInternal
	case vetutil.LayerCoreFoundationActor:
		return dst == vetutil.LayerCoreDomain || isFoundationLayer(dst)
	default:
		return false
	}
}

func isCoreRuntimeOrRootLayerAllowed(src, dst vetutil.Layer) bool {
	if isSSHNetLayer(src) {
		return isCommonCoreBase(dst) || dst == vetutil.LayerCoreOSFS || isSSHNetLayer(dst)
	}
	switch src {
	case vetutil.LayerCorePool, vetutil.LayerCoreGate, vetutil.LayerCoreSim:
		return isCommonCoreBase(dst) || dst == src
	case vetutil.LayerCoreUsecase:
		return isCommonCoreBase(dst) || slices.Contains([]vetutil.Layer{vetutil.LayerCorePool, vetutil.LayerCoreGate, vetutil.LayerCoreUsecase}, dst)
	case vetutil.LayerCoreMCPRuntime:
		return isCommonCoreBase(dst) || slices.Contains([]vetutil.Layer{vetutil.LayerCoreGate, vetutil.LayerCoreUsecase, vetutil.LayerCoreMCPRuntime}, dst)
	case vetutil.LayerCoreEngine:
		// 生产核心门面禁止引入 tck、sim、core/osfs 内部子层及任何未登记 core/foundation 层。
		return vetutil.IsCoreLayer(dst) && !isUnregisteredCoreLayer(dst) &&
			dst != vetutil.LayerCorePortsTCK && dst != vetutil.LayerCoreSim &&
			dst != vetutil.LayerCoreOSFSWinPipe && dst != vetutil.LayerCoreOSFSUnixIPC && dst != vetutil.LayerCoreOSFSInternal
	default:
		return isHostOrEntryLayerAllowed(src, dst)
	}
}

func isHostOrEntryLayerAllowed(src, dst vetutil.Layer) bool {
	switch src {
	case vetutil.LayerInternalI18n:
		return slices.Contains([]vetutil.Layer{
			vetutil.LayerCoreDomain, vetutil.LayerCoreConc, vetutil.LayerInternalI18n,
		}, dst)
	case vetutil.LayerHostSys, vetutil.LayerHostVault, vetutil.LayerHostOther:
		return isHostLayer(dst) || slices.Contains([]vetutil.Layer{
			vetutil.LayerCoreDomain, vetutil.LayerCorePorts, vetutil.LayerCoreOSFS, vetutil.LayerCoreConc, vetutil.LayerInternalI18n,
		}, dst)
	case vetutil.LayerEntry:
		return slices.Contains([]vetutil.Layer{
			vetutil.LayerCoreDomain, vetutil.LayerCoreEvents, vetutil.LayerCoreConc, vetutil.LayerCoreEngine, vetutil.LayerEntry, vetutil.LayerInternalI18n,
		}, dst)
	case vetutil.LayerCmdXops:
		return isHostLayer(dst) || slices.Contains([]vetutil.Layer{
			vetutil.LayerCoreDomain, vetutil.LayerCorePorts, vetutil.LayerCoreEvents,
			vetutil.LayerCoreOSFS, vetutil.LayerCoreConc, vetutil.LayerCoreEngine,
			vetutil.LayerEntry, vetutil.LayerInternalI18n, vetutil.LayerCmdXops,
		}, dst)
	case vetutil.LayerMigrateVault:
		return isMigrateBaseAllowed(dst) || dst == vetutil.LayerMigrateVault
	case vetutil.LayerMigrate:
		return isMigrateBaseAllowed(dst) || dst == vetutil.LayerMigrate || dst == vetutil.LayerMigrateVault
	case vetutil.LayerCmdMigrate:
		return isMigrateBaseAllowed(dst) || dst == vetutil.LayerMigrate || dst == vetutil.LayerMigrateVault || dst == vetutil.LayerCmdMigrate
	case vetutil.LayerToolsXopsvet:
		return dst == vetutil.LayerToolsXopsvet
	default:
		return false
	}
}

// isMigrateBaseAllowed 返回 ADR-018 独立迁移层（只出不进）共享允许单向依赖的基础层集合。
func isMigrateBaseAllowed(dst vetutil.Layer) bool {
	return isHostLayer(dst) || slices.Contains([]vetutil.Layer{
		vetutil.LayerCoreDomain, vetutil.LayerCorePorts, vetutil.LayerCoreOSFS, vetutil.LayerCoreConc, vetutil.LayerInternalI18n,
	}, dst)
}

func isCommonCoreBase(dst vetutil.Layer) bool {
	return isFoundationLayer(dst) || slices.Contains([]vetutil.Layer{vetutil.LayerCoreDomain, vetutil.LayerCorePorts, vetutil.LayerCoreEvents, vetutil.LayerCoreConc}, dst)
}

func isFoundationLayer(dst vetutil.Layer) bool {
	return dst == vetutil.LayerCoreFoundationActor || dst == vetutil.LayerCoreFoundationTrace
}

func isSSHNetLayer(layer vetutil.Layer) bool {
	return layer == vetutil.LayerCoreSSHNetDial || layer == vetutil.LayerCoreSSHNetPriv || layer == vetutil.LayerCoreSSHNetOther
}

func isHostLayer(dst vetutil.Layer) bool {
	return dst == vetutil.LayerHostSys || dst == vetutil.LayerHostVault || dst == vetutil.LayerHostOther
}
