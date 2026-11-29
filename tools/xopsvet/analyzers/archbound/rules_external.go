package archbound

import (
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
)

// checkExternalImport 按全量 Fail-Closed 白名单矩阵裁决各架构层的外部第三方依赖（default: false）。
// 注：非 domain/i18n 叶包测试文件的 go.uber.org/goleak 已由 isCommonTestImportAllowed 前置放行。
func checkExternalImport(src vetutil.PkgInfo, isTest bool, impPath string) (string, bool) {
	if isAllowedCoreExternalImport(src, isTest, impPath) || isAllowedRootOrToolsExternalImport(src, isTest, impPath) {
		return "", true
	}
	return fmt.Sprintf("当前架构层禁止导入外部第三方包 %q", impPath), false
}

func isAllowedCoreExternalImport(src vetutil.PkgInfo, isTest bool, impPath string) bool {
	switch src.Layer {
	case vetutil.LayerCoreDomain:
		return !isI18nInternalSubpkg(src.BasePath) && impPath == "golang.org/x/text/unicode/norm"
	case vetutil.LayerCorePortsTCK:
		return impPath == "go.uber.org/goleak"
	case vetutil.LayerCoreOSFS:
		return impPath == "golang.org/x/sys/unix" || impPath == "golang.org/x/sys/windows"
	case vetutil.LayerCoreOSFSWinPipe:
		return impPath == "golang.org/x/sys/windows"
	case vetutil.LayerCoreOSFSUnixIPC:
		return impPath == "golang.org/x/sys/unix"
	case vetutil.LayerCoreSSHNetDial, vetutil.LayerCoreSSHNetPriv:
		return impPath == "golang.org/x/crypto/ssh"
	case vetutil.LayerCoreSSHNetOther:
		if impPath == "golang.org/x/crypto/ssh" {
			return true
		}
		return matchBasePrefix(src.BasePath, vetutil.ModulePrefix+"/core/internal/sshnet/mux") &&
			impPath == "golang.org/x/sys/windows"
	case vetutil.LayerCoreEngine:
		return isTest && impPath == "golang.org/x/crypto/ssh"
	case vetutil.LayerCorePorts, vetutil.LayerCoreEvents, vetutil.LayerCoreOSFSInternal,
		vetutil.LayerCoreConc, vetutil.LayerCoreFoundationActor, vetutil.LayerCoreFoundationTrace,
		vetutil.LayerCoreFoundationOther, vetutil.LayerCorePool, vetutil.LayerCoreGate,
		vetutil.LayerCoreUsecase, vetutil.LayerCoreMCPRuntime, vetutil.LayerCoreSim, vetutil.LayerCoreOther:
		return false
	default:
		return false
	}
}

func isAllowedRootOrToolsExternalImport(src vetutil.PkgInfo, isTest bool, impPath string) bool {
	switch src.Layer {
	case vetutil.LayerInternalI18n:
		return !isI18nInternalSubpkg(src.BasePath) && impPath == "go.yaml.in/yaml/v3"
	case vetutil.LayerHostSys:
		return isAllowedHostSysExternal(src.BasePath, impPath)
	case vetutil.LayerHostVault:
		return isAllowedHostVaultExternal(src.BasePath, impPath)
	case vetutil.LayerHostOther:
		return matchBasePrefix(src.BasePath, vetutil.ModulePrefix+"/internal/host/store/yamlcodec") &&
			impPath == "go.yaml.in/yaml/v3"
	case vetutil.LayerEntry:
		return isAllowedEntryExternal(src.BasePath, impPath)
	case vetutil.LayerCmdXops:
		return isTest && (impPath == "charm.land/bubbletea/v2" || impPath == "golang.org/x/crypto/ssh")
	case vetutil.LayerMigrateVault:
		return impPath == "golang.org/x/crypto/argon2" || impPath == "golang.org/x/crypto/ssh"
	case vetutil.LayerMigrate:
		return impPath == "go.yaml.in/yaml/v3" || impPath == "golang.org/x/crypto/ssh"
	case vetutil.LayerCmdMigrate:
		return isTest && (impPath == "go.yaml.in/yaml/v3" || impPath == "golang.org/x/crypto/ssh")
	case vetutil.LayerToolsXopsvet:
		return strings.HasPrefix(impPath, "golang.org/x/tools/")
	default:
		return false
	}
}

func isAllowedHostSysExternal(basePath, impPath string) bool {
	if impPath == "golang.org/x/sys/unix" || impPath == "golang.org/x/sys/windows" {
		return true
	}
	return matchBasePrefix(basePath, vetutil.ModulePrefix+"/internal/host/sys/agent") &&
		(impPath == "golang.org/x/crypto/ssh" || impPath == "golang.org/x/crypto/ssh/agent")
}

// isAllowedHostVaultExternal 按子包最小权限锁死 internal/host/vault 外部三方库依赖（根 vault 包 0 外部库）。
func isAllowedHostVaultExternal(basePath, impPath string) bool {
	const prefix = vetutil.ModulePrefix + "/internal/host/vault/"
	switch {
	case matchBasePrefix(basePath, prefix+"offline"):
		return impPath == "golang.org/x/crypto/argon2" || impPath == "golang.org/x/crypto/chacha20poly1305"
	case matchBasePrefix(basePath, prefix+"helper"):
		return impPath == "golang.org/x/crypto/argon2"
	case matchBasePrefix(basePath, prefix+"keychain"):
		return impPath == "github.com/ebitengine/purego"
	case matchBasePrefix(basePath, prefix+"secretservice"):
		return impPath == "github.com/godbus/dbus/v5"
	case matchBasePrefix(basePath, prefix+"wincred"):
		return impPath == "golang.org/x/sys/windows"
	default:
		return false
	}
}

func isAllowedEntryExternal(basePath, impPath string) bool {
	if matchBasePrefix(basePath, vetutil.ModulePrefix+"/internal/entry/tui") {
		return impPath == "charm.land/bubbletea/v2" || impPath == "charm.land/lipgloss/v2"
	}
	if matchBasePrefix(basePath, vetutil.ModulePrefix+"/internal/entry/cli/cmdops") {
		return impPath == "go.yaml.in/yaml/v3"
	}
	return false
}
