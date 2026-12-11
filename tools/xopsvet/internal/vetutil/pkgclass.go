package vetutil

import (
	"strings"

	"golang.org/x/tools/go/analysis"
)

const ModulePrefix = "github.com/wentf9/xops-cli"

type Layer uint8

const (
	LayerUnknown Layer = iota
	LayerCoreDomain
	LayerCorePorts
	LayerCorePortsTCK
	LayerCoreEvents
	LayerCoreOSFS
	LayerCoreOSFSWinPipe
	LayerCoreOSFSUnixIPC
	LayerCoreOSFSInternal
	LayerCoreConc
	LayerCoreEngine
	LayerCoreFoundationActor
	LayerCoreFoundationTrace
	LayerCoreFoundationTextCodec
	LayerCoreFoundationOther
	LayerCorePool
	LayerCoreGate
	LayerCoreUsecase
	LayerCoreMCPRuntime
	LayerCoreSSHNetDial
	LayerCoreSSHNetPriv
	LayerCoreSSHNetOther
	LayerCoreSim
	LayerCoreOther
	LayerInternalI18n
	LayerTermStyle
	LayerSharedLeaf
	LayerHostSys
	LayerHostVault
	LayerHostPathWire
	LayerHostOther
	LayerEntry
	LayerCmdXops
	LayerMigrateVault
	LayerMigrate
	LayerCmdMigrate
	LayerToolsXopsvet
)

type PkgInfo struct {
	RawPath        string
	BasePath       string
	Layer          Layer
	IsExternalTest bool
	IsXops         bool
}

type layerPrefixRule struct {
	prefix string
	layer  Layer
}

func IsSyntheticTestMain(pass *analysis.Pass) bool {
	return pass != nil && pass.Pkg != nil && strings.HasSuffix(pass.Pkg.Path(), ".test") && pass.Pkg.Name() == "main"
}

func NormalizePkgPath(pkgPath string) (base string, isExtTest bool) {
	p, _, _ := strings.Cut(pkgPath, " [")
	if trimmed, ok := strings.CutSuffix(p, "_test"); ok {
		return trimmed, true
	}
	return p, false
}

func ClassifyPackage(pkgPath string) PkgInfo {
	base, isExtTest := NormalizePkgPath(pkgPath)
	return classifyWithExt(pkgPath, base, isExtTest)
}

func ClassifyPass(pass *analysis.Pass) PkgInfo {
	if pass == nil || pass.Pkg == nil {
		return PkgInfo{}
	}
	info := ClassifyPackage(pass.Pkg.Path())
	if !info.IsExternalTest || len(pass.Files) == 0 {
		return info
	}
	for _, f := range pass.Files {
		if !IsTestFile(pass, f) {
			raw, _, _ := strings.Cut(pass.Pkg.Path(), " [")
			return classifyWithExt(pass.Pkg.Path(), raw, false)
		}
	}
	return info
}

func classifyWithExt(rawPath, base string, isExtTest bool) PkgInfo {
	if base != ModulePrefix && !strings.HasPrefix(base, ModulePrefix+"/") {
		return PkgInfo{RawPath: rawPath, BasePath: base, Layer: LayerUnknown, IsExternalTest: isExtTest}
	}
	rel := strings.TrimPrefix(strings.TrimPrefix(base, ModulePrefix), "/")
	return PkgInfo{RawPath: rawPath, BasePath: base, Layer: classifyRelPath(rel), IsExternalTest: isExtTest, IsXops: true}
}

func classifyRelPath(rel string) Layer {
	rules := []layerPrefixRule{
		{"core/internal/foundation/actor", LayerCoreFoundationActor},
		{"core/internal/foundation/trace", LayerCoreFoundationTrace},
		{"core/internal/foundation/textcodec", LayerCoreFoundationTextCodec},
		{"core/internal/foundation", LayerCoreFoundationOther},
		{"core/internal/pool", LayerCorePool},
		{"core/internal/gate", LayerCoreGate},
		{"core/internal/usecase", LayerCoreUsecase},
		{"core/internal/mcpruntime", LayerCoreMCPRuntime},
		{"core/internal/sshnet/dial", LayerCoreSSHNetDial},
		{"core/internal/sshnet/priv", LayerCoreSSHNetPriv},
		{"core/internal/sshnet", LayerCoreSSHNetOther},
		{"core/internal/sim", LayerCoreSim},
		{"core/domain", LayerCoreDomain},
		{"core/ports/tck", LayerCorePortsTCK},
		{"core/ports", LayerCorePorts},
		{"core/events", LayerCoreEvents},
		{"core/osfs/internal/winpipe", LayerCoreOSFSWinPipe},
		{"core/osfs/internal/unixipc", LayerCoreOSFSUnixIPC},
		{"core/osfs/internal", LayerCoreOSFSInternal},
		{"core/osfs", LayerCoreOSFS},
		{"core/conc", LayerCoreConc},
		{"core/engine", LayerCoreEngine},
		{"core", LayerCoreOther},
		{"internal/i18n", LayerInternalI18n},
		{"internal/termstyle", LayerTermStyle},
		{"internal/cliflag", LayerSharedLeaf},
		{"internal/playbookcodec", LayerSharedLeaf},
		{"internal/buildinfo", LayerSharedLeaf},
		{"internal/host/sys", LayerHostSys},
		{"internal/host/vault", LayerHostVault},
		{"internal/host/pathwire", LayerHostPathWire},
		{"internal/host", LayerHostOther},
		{"internal/entry", LayerEntry},
		{"internal/migrate/legacyvault", LayerMigrateVault},
		{"internal/migrate", LayerMigrate},
		{"cmd/xops-migrate", LayerCmdMigrate},
		{"cmd/xops", LayerCmdXops},
		{"tools/xopsvet", LayerToolsXopsvet},
	}
	for _, r := range rules {
		if matchPkgPrefix(rel, r.prefix) {
			return r.layer
		}
	}
	return LayerUnknown
}

func matchPkgPrefix(rel, prefix string) bool {
	return rel == prefix || strings.HasPrefix(rel, prefix+"/")
}

func IsStdlibImport(impPath string) bool {
	if impPath == "" || impPath == "C" {
		return false
	}
	head, _, _ := strings.Cut(impPath, "/")
	return !strings.Contains(head, ".")
}

func IsCoreLayer(layer Layer) bool { return layer >= LayerCoreDomain && layer <= LayerCoreOther }

func AllowContextValue(info PkgInfo) bool {
	return !info.IsExternalTest && info.Layer == LayerCoreFoundationTrace
}

func AllowOSFSPrimitives(info PkgInfo) bool {
	return !info.IsExternalTest && info.Layer == LayerCoreOSFS
}

func AllowSysExecEnv(info PkgInfo) bool { return !info.IsExternalTest && info.Layer == LayerHostSys }

func AllowBareGo(info PkgInfo) bool { return !info.IsExternalTest && info.Layer == LayerCoreConc }

func AllowSecretPlaintext(info PkgInfo) bool {
	if info.IsExternalTest {
		return false
	}
	return info.Layer == LayerHostVault || info.Layer == LayerCoreSSHNetDial || info.Layer == LayerCoreSSHNetPriv ||
		info.Layer == LayerCoreSim || info.Layer == LayerMigrateVault ||
		(info.Layer == LayerCoreDomain && matchPkgPrefix(info.BasePath, ModulePrefix+"/core/domain/secret"))
}

func AllowNolint(info PkgInfo) bool {
	if info.IsExternalTest {
		return false
	}
	return (AllowSecretPlaintext(info) && info.Layer != LayerCoreSim && info.Layer != LayerMigrateVault) ||
		info.BasePath == ModulePrefix+"/core/osfs" || info.Layer == LayerCoreConc ||
		info.Layer == LayerCoreFoundationTrace || info.Layer == LayerHostSys
}
