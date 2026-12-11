package archbound

import (
	"fmt"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
)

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
	return checkInternalImport(src, dst, isTest, impPath)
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
	coreMCPRuntimePrefix    = vetutil.ModulePrefix + "/core/internal/mcpruntime"
	internalI18nPrefix      = vetutil.ModulePrefix + "/internal/i18n"
	internalI18nIntPrefix   = internalI18nPrefix + "/internal"
)

func isI18nInternalSubpkg(basePath string) bool {
	return matchBasePrefix(basePath, coreDomainI18nIntPrefix) || matchBasePrefix(basePath, internalI18nIntPrefix)
}

func checkInternalImport(src, dst vetutil.PkgInfo, isTest bool, impPath string) (string, bool) {
	if reason, allowed, handled := checkI18nInternalSubpkgImport(src, dst, impPath); handled {
		return reason, allowed
	}
	if matchBasePrefix(src.BasePath, coreDomainI18nPrefix) && !matchBasePrefix(dst.BasePath, coreDomainI18nPrefix) {
		return fmt.Sprintf("core/domain/i18n 为绝对叶包，禁止导入同层或其他仓内包 %q", impPath), false
	}
	if src.Layer == vetutil.LayerSharedLeaf && dst.Layer == vetutil.LayerSharedLeaf && !sameSharedLeafRoot(src.BasePath, dst.BasePath) {
		return fmt.Sprintf("共享纯叶包 %q 禁止跨叶包导入 %q", src.BasePath, impPath), false
	}
	if src.Layer == vetutil.LayerCoreEngine && dst.Layer == vetutil.LayerCoreMCPRuntime {
		return checkEngineMCPRuntimeImport(dst.BasePath, isTest, impPath)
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

func checkEngineMCPRuntimeImport(dstBase string, isTest bool, impPath string) (string, bool) {
	if dstBase == coreMCPRuntimePrefix {
		return "", true
	}
	if isTest && (dstBase == coreMCPRuntimePrefix+"/protocol" || dstBase == coreMCPRuntimePrefix+"/tools") {
		return "", true
	}
	return fmt.Sprintf("架构边界违规：core/engine 仅允许导入 core/internal/mcpruntime 根门面，禁止穿透导入 %q", impPath), false
}

func checkI18nInternalSubpkgImport(src, dst vetutil.PkgInfo, impPath string) (string, bool, bool) {
	if src.BasePath == coreCatalogPrefix {
		if strings.HasPrefix(dst.BasePath, coreCatalogPrefix+"/") {
			return "", true, true
		}
		return fmt.Sprintf("core/domain/i18n/internal/corecatalog 禁止导入非子分片仓内包 %q", impPath), false, true
	}
	if isI18nInternalSubpkg(src.BasePath) {
		return fmt.Sprintf("i18n 内部叶包 %q 禁止导入任何 XOps 仓内包 %q", src.BasePath, impPath), false, true
	}
	return "", false, false
}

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
	case vetutil.LayerCorePorts, vetutil.LayerCoreEvents, vetutil.LayerCoreFoundationTrace, vetutil.LayerCoreFoundationTextCodec:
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
	case vetutil.LayerTermStyle:
		return dst == vetutil.LayerCoreDomain || dst == vetutil.LayerTermStyle
	case vetutil.LayerSharedLeaf:
		return slices.Contains([]vetutil.Layer{
			vetutil.LayerCoreDomain, vetutil.LayerInternalI18n, vetutil.LayerTermStyle, vetutil.LayerSharedLeaf,
		}, dst)
	case vetutil.LayerHostPathWire:
		return slices.Contains([]vetutil.Layer{
			vetutil.LayerCoreDomain, vetutil.LayerCorePorts, vetutil.LayerCoreOSFS,
			vetutil.LayerInternalI18n, vetutil.LayerTermStyle, vetutil.LayerSharedLeaf, vetutil.LayerHostPathWire,
		}, dst)
	case vetutil.LayerHostSys, vetutil.LayerHostVault, vetutil.LayerHostOther:
		return isHostLayer(dst) || slices.Contains([]vetutil.Layer{
			vetutil.LayerCoreDomain, vetutil.LayerCorePorts, vetutil.LayerCoreOSFS, vetutil.LayerCoreConc,
			vetutil.LayerInternalI18n, vetutil.LayerTermStyle, vetutil.LayerSharedLeaf,
		}, dst)
	case vetutil.LayerEntry:
		return slices.Contains([]vetutil.Layer{
			vetutil.LayerCoreDomain, vetutil.LayerCoreEvents, vetutil.LayerCoreConc, vetutil.LayerCoreEngine,
			vetutil.LayerEntry, vetutil.LayerInternalI18n, vetutil.LayerTermStyle, vetutil.LayerSharedLeaf,
		}, dst)
	case vetutil.LayerCmdXops:
		return isHostLayer(dst) || slices.Contains([]vetutil.Layer{
			vetutil.LayerCoreDomain, vetutil.LayerCorePorts, vetutil.LayerCoreEvents,
			vetutil.LayerCoreOSFS, vetutil.LayerCoreConc, vetutil.LayerCoreEngine,
			vetutil.LayerEntry, vetutil.LayerInternalI18n, vetutil.LayerTermStyle, vetutil.LayerSharedLeaf, vetutil.LayerCmdXops,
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

func isMigrateBaseAllowed(dst vetutil.Layer) bool {
	return isHostLayer(dst) || slices.Contains([]vetutil.Layer{
		vetutil.LayerCoreDomain, vetutil.LayerCorePorts, vetutil.LayerCoreOSFS, vetutil.LayerCoreConc,
		vetutil.LayerInternalI18n, vetutil.LayerTermStyle, vetutil.LayerSharedLeaf,
	}, dst)
}

func sameSharedLeafRoot(srcBase, dstBase string) bool {
	for _, root := range []string{
		vetutil.ModulePrefix + "/internal/cliflag",
		vetutil.ModulePrefix + "/internal/playbookcodec",
		vetutil.ModulePrefix + "/internal/buildinfo",
	} {
		if matchBasePrefix(srcBase, root) && matchBasePrefix(dstBase, root) {
			return true
		}
	}
	return false
}

func isCommonCoreBase(dst vetutil.Layer) bool {
	return isFoundationLayer(dst) || slices.Contains([]vetutil.Layer{vetutil.LayerCoreDomain, vetutil.LayerCorePorts, vetutil.LayerCoreEvents, vetutil.LayerCoreConc}, dst)
}

func isFoundationLayer(dst vetutil.Layer) bool {
	return dst == vetutil.LayerCoreFoundationActor || dst == vetutil.LayerCoreFoundationTrace || dst == vetutil.LayerCoreFoundationTextCodec
}

func isSSHNetLayer(layer vetutil.Layer) bool {
	return layer == vetutil.LayerCoreSSHNetDial || layer == vetutil.LayerCoreSSHNetPriv || layer == vetutil.LayerCoreSSHNetOther
}

func isHostLayer(dst vetutil.Layer) bool {
	return dst == vetutil.LayerHostSys || dst == vetutil.LayerHostVault || dst == vetutil.LayerHostPathWire || dst == vetutil.LayerHostOther
}
