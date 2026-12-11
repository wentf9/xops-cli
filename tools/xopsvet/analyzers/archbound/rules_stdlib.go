package archbound

import (
	"fmt"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
)

func checkStdlibImport(src vetutil.PkgInfo, isTest bool, impPath string) (string, bool) {
	switch src.Layer {
	case vetutil.LayerCoreDomain:
		return checkDomainStdlibImport(src, isTest, impPath)
	case vetutil.LayerInternalI18n:
		return checkInternalI18nStdlibImport(src, isTest, impPath)
	case vetutil.LayerTermStyle:
		return checkTermStyleStdlibImport(impPath)
	case vetutil.LayerSharedLeaf:
		return checkSharedLeafStdlibImport(src, impPath)
	case vetutil.LayerCorePorts, vetutil.LayerCorePortsTCK:
		return checkPortsStdlibImport(src.Layer, impPath)
	case vetutil.LayerCoreEvents:
		if isEventsBannedStdlib(impPath) || isGlobalBannedStdlib(impPath) || impPath == "reflect" {
			return fmt.Sprintf("core/events 禁止导入系统/网络标准库 %q", impPath), false
		}
		return "", true
	case vetutil.LayerCoreOSFS, vetutil.LayerCoreOSFSWinPipe, vetutil.LayerCoreOSFSUnixIPC, vetutil.LayerCoreOSFSInternal:
		return checkOSFSStdlibImport(src.Layer, impPath)
	case vetutil.LayerCoreConc, vetutil.LayerCoreFoundationActor, vetutil.LayerCoreFoundationTrace:
		if isPureMemoryStdlibBanned(impPath) {
			return fmt.Sprintf("core/conc 与 core/internal/foundation/{actor,trace} 禁止导入非纯内存 I/O、反射或随机标准库 %q", impPath), false
		}
		return "", true
	case vetutil.LayerCoreFoundationTextCodec:
		if isPureMemoryStdlibBanned(impPath) {
			return fmt.Sprintf("core/internal/foundation/textcodec 禁止导入非纯内存 I/O、反射或随机标准库 %q", impPath), false
		}
		return "", true
	case vetutil.LayerCoreOther:
		return fmt.Sprintf("未知 core/ 包路径 %q，未在 RFC §2.1/§2.3 授权包清单内", src.BasePath), false
	case vetutil.LayerCoreFoundationOther:
		return fmt.Sprintf("未登记 core/internal/foundation 子包 %q，未在 RFC §2.1/§2.3 授权包清单内", src.BasePath), false
	case vetutil.LayerCorePool, vetutil.LayerCoreGate, vetutil.LayerCoreUsecase, vetutil.LayerCoreSim,
		vetutil.LayerCoreMCPRuntime, vetutil.LayerCoreEngine,
		vetutil.LayerCoreSSHNetDial, vetutil.LayerCoreSSHNetPriv, vetutil.LayerCoreSSHNetOther:
		return checkCoreRuntimeStdlibImport(src, isTest, impPath)
	case vetutil.LayerHostSys, vetutil.LayerHostVault, vetutil.LayerHostPathWire, vetutil.LayerHostOther,
		vetutil.LayerEntry, vetutil.LayerCmdXops,
		vetutil.LayerMigrateVault, vetutil.LayerMigrate, vetutil.LayerCmdMigrate,
		vetutil.LayerToolsXopsvet:
		return checkRootAndToolsStdlibImport(src, isTest, impPath)
	default:
		return fmt.Sprintf("未知或未登记架构层禁止导入标准库 %q", impPath), false
	}
}

func isGlobalBannedStdlib(impPath string) bool {
	return impPath == "net/rpc" || strings.HasPrefix(impPath, "net/rpc/") ||
		slices.Contains([]string{
			"plugin", "runtime/cgo", "io/ioutil", "log/syslog",
			"net/http/cgi", "net/http/fcgi",
		}, impPath)
}

func isOSFamily(impPath string) bool {
	return impPath == "os" || strings.HasPrefix(impPath, "os/")
}

func isNetFamily(impPath string) bool {
	return impPath == "net" || strings.HasPrefix(impPath, "net/")
}

func isHTTPFamily(impPath string) bool {
	return impPath == "net/http" || strings.HasPrefix(impPath, "net/http/")
}

func isLogFamily(impPath string) bool {
	return impPath == "log" || strings.HasPrefix(impPath, "log/")
}

func checkDomainStdlibImport(src vetutil.PkgInfo, isTest bool, impPath string) (string, bool) {
	if !isTest && matchBasePrefix(src.BasePath, coreCatalogPrefix) {
		if impPath != "slices" {
			return fmt.Sprintf("core/domain/i18n/internal/corecatalog/** 生产代码仅允许导入标准库 \"slices\"，禁止导入 %q", impPath), false
		}
		return "", true
	}
	if isTest && isI18nTestASTStdlib(src.BasePath, impPath) {
		return "", true
	}
	if !isDomainAllowedStdlib(src.BasePath, impPath) {
		return fmt.Sprintf("core/domain/** 禁止导入非白名单标准库 %q", impPath), false
	}
	return "", true
}

func checkInternalI18nStdlibImport(src vetutil.PkgInfo, isTest bool, impPath string) (string, bool) {
	if isTest && isI18nTestASTStdlib(src.BasePath, impPath) {
		return "", true
	}
	if !isInternalI18nAllowedStdlib(impPath) {
		return fmt.Sprintf("internal/i18n 禁止导入非纯内存/非白名单标准库 %q", impPath), false
	}
	return "", true
}

func isI18nTestASTStdlib(basePath, impPath string) bool {
	if basePath != coreDomainI18nPrefix && basePath != internalI18nPrefix {
		return false
	}
	return slices.Contains([]string{"go/ast", "go/parser", "go/token", "os"}, impPath)
}

func checkPortsStdlibImport(layer vetutil.Layer, impPath string) (string, bool) {
	if isGlobalBannedStdlib(impPath) || slices.Contains([]string{"os/exec", "syscall", "unsafe", "reflect"}, impPath) {
		return fmt.Sprintf("core/ports 禁止导入底层系统或高危标准库 %q", impPath), false
	}
	if layer == vetutil.LayerCorePorts && (impPath == "testing" || strings.HasPrefix(impPath, "testing/")) {
		return fmt.Sprintf("core/ports 生产代码禁止导入 %q", impPath), false
	}
	return "", true
}

func checkOSFSStdlibImport(layer vetutil.Layer, impPath string) (string, bool) {
	switch layer {
	case vetutil.LayerCoreOSFS:
		return checkOSFSRootStdlibImport(impPath)
	case vetutil.LayerCoreOSFSWinPipe:
		if isOSFSInternalBannedBase(impPath) || strings.HasPrefix(impPath, "os/") || strings.HasPrefix(impPath, "net/") {
			return fmt.Sprintf("core/osfs/internal/winpipe 禁止导入受限标准库 %q", impPath), false
		}
		return "", true
	case vetutil.LayerCoreOSFSUnixIPC:
		if isOSFSInternalBannedBase(impPath) || isOSFamily(impPath) || strings.HasPrefix(impPath, "net/") {
			return fmt.Sprintf("core/osfs/internal/unixipc 禁止导入受限标准库 %q", impPath), false
		}
		return "", true
	case vetutil.LayerCoreOSFSInternal:
		if isOSFSInternalBannedBase(impPath) || isOSFamily(impPath) || isNetFamily(impPath) {
			return fmt.Sprintf("core/osfs/internal/** 纯辅助层禁止导入系统、网络或高危标准库 %q", impPath), false
		}
		return "", true
	default:
		return fmt.Sprintf("未知 OSFS 架构层禁止导入标准库 %q", impPath), false
	}
}

func checkOSFSRootStdlibImport(impPath string) (string, bool) {
	if strings.HasPrefix(impPath, "net/") || impPath == "os/exec" {
		return fmt.Sprintf("core/osfs 禁止导入网络子包或进程执行标准库 %q", impPath), false
	}
	if isGlobalBannedStdlib(impPath) || slices.Contains([]string{"crypto/tls", "log/syslog", "reflect"}, impPath) {
		return fmt.Sprintf("core/osfs 禁止导入 TLS、系统日志、反射或高危标准库 %q", impPath), false
	}
	return "", true
}

func isOSFSInternalBannedBase(impPath string) bool {
	return isGlobalBannedStdlib(impPath) ||
		slices.Contains([]string{"syscall", "unsafe", "reflect", "crypto/tls", "embed", "path/filepath"}, impPath)
}

func checkCoreRuntimeStdlibImport(src vetutil.PkgInfo, isTest bool, impPath string) (string, bool) {
	if isGlobalBannedStdlib(impPath) || impPath == "reflect" || impPath == "unsafe" {
		return fmt.Sprintf("核心运行层禁止导入反射、unsafe 或高危标准库 %q", impPath), false
	}
	if impPath == "os/exec" && (!isTest || (src.Layer != vetutil.LayerCoreUsecase && src.Layer != vetutil.LayerCoreEngine)) {
		return fmt.Sprintf("核心运行层禁止导入进程执行标准库 %q", impPath), false
	}
	if impPath == "syscall" && !matchBasePrefix(src.BasePath, vetutil.ModulePrefix+"/core/internal/sshnet/mux") {
		return fmt.Sprintf("核心运行层禁止导入底层系统调用标准库 %q", impPath), false
	}
	if isTest {
		return "", true
	}
	return checkCoreRuntimeProdStdlib(src.Layer, impPath)
}

func checkCoreRuntimeProdStdlib(layer vetutil.Layer, impPath string) (string, bool) {
	if slices.Contains([]string{"embed", "path/filepath", "crypto/tls"}, impPath) {
		return fmt.Sprintf("核心运行层生产代码禁止导入标准库 %q", impPath), false
	}
	switch layer {
	case vetutil.LayerCorePool, vetutil.LayerCoreGate, vetutil.LayerCoreUsecase, vetutil.LayerCoreSim:
		if isOSFamily(impPath) || isHTTPFamily(impPath) {
			return fmt.Sprintf("核心运行层生产代码禁止导入 OS 或 HTTP 标准库 %q", impPath), false
		}
	case vetutil.LayerCoreMCPRuntime, vetutil.LayerCoreEngine:
		if isOSFamily(impPath) {
			return fmt.Sprintf("核心运行层生产代码禁止导入 OS 标准库 %q", impPath), false
		}
	case vetutil.LayerCoreSSHNetDial, vetutil.LayerCoreSSHNetPriv, vetutil.LayerCoreSSHNetOther:
		if isHTTPFamily(impPath) {
			return fmt.Sprintf("sshnet 生产代码禁止导入 HTTP 标准库 %q", impPath), false
		}
	default:
		return fmt.Sprintf("未知核心运行层禁止导入标准库 %q", impPath), false
	}
	return "", true
}

func checkRootAndToolsStdlibImport(src vetutil.PkgInfo, isTest bool, impPath string) (string, bool) {
	if isGlobalBannedStdlib(impPath) || impPath == "embed" {
		return fmt.Sprintf("当前架构层禁止导入高危或嵌入标准库 %q", impPath), false
	}
	if impPath == "reflect" && src.Layer != vetutil.LayerToolsXopsvet {
		return fmt.Sprintf("非 tools/xopsvet 架构层禁止导入反射标准库 %q", impPath), false
	}
	switch src.Layer {
	case vetutil.LayerHostSys:
		return "", true
	case vetutil.LayerHostVault:
		return checkHostVaultStdlibImport(src.BasePath, isTest, impPath)
	case vetutil.LayerHostPathWire, vetutil.LayerHostOther:
		return checkHostOtherStdlibImport(isTest, impPath)
	case vetutil.LayerEntry:
		return checkEntryStdlibImport(impPath)
	case vetutil.LayerCmdXops, vetutil.LayerCmdMigrate:
		return checkCmdStdlibImport(isTest, impPath)
	case vetutil.LayerMigrateVault:
		return checkMigrateVaultStdlibImport(isTest, impPath)
	case vetutil.LayerMigrate:
		return checkMigrateStdlibImport(isTest, impPath)
	case vetutil.LayerToolsXopsvet:
		if impPath == "unsafe" || impPath == "os/exec" || impPath == "syscall" || isNetFamily(impPath) || impPath == "crypto/tls" {
			return fmt.Sprintf("tools/xopsvet 禁止导入系统或网络标准库 %q", impPath), false
		}
		return "", true
	default:
		return fmt.Sprintf("未知架构层禁止导入标准库 %q", impPath), false
	}
}

func checkHostVaultStdlibImport(basePath string, isTest bool, impPath string) (string, bool) {
	if impPath == "syscall" || impPath == "crypto/tls" || isHTTPFamily(impPath) {
		return fmt.Sprintf("internal/host/vault 禁止导入受限标准库 %q", impPath), false
	}
	if impPath == "unsafe" &&
		!matchBasePrefix(basePath, vetutil.ModulePrefix+"/internal/host/vault/keychain") &&
		!matchBasePrefix(basePath, vetutil.ModulePrefix+"/internal/host/vault/wincred") {
		return fmt.Sprintf("仅 keychain/wincred 允许导入 %q", impPath), false
	}
	if !isTest && (isOSFamily(impPath) || impPath == "path/filepath" || impPath == "net") {
		return fmt.Sprintf("internal/host/vault 生产代码禁止导入标准库 %q", impPath), false
	}
	return "", true
}

func checkHostOtherStdlibImport(isTest bool, impPath string) (string, bool) {
	if impPath == "syscall" || impPath == "unsafe" || impPath == "crypto/tls" || isHTTPFamily(impPath) {
		return fmt.Sprintf("internal/host 禁止导入受限标准库 %q", impPath), false
	}
	if !isTest && (isOSFamily(impPath) || isNetFamily(impPath) || impPath == "path/filepath") {
		return fmt.Sprintf("internal/host 生产代码禁止导入系统或网络标准库 %q", impPath), false
	}
	return "", true
}

func checkEntryStdlibImport(impPath string) (string, bool) {
	if isOSFamily(impPath) || slices.Contains([]string{"syscall", "unsafe", "crypto/tls", "path/filepath"}, impPath) {
		return fmt.Sprintf("internal/entry 禁止导入系统或高危标准库 %q", impPath), false
	}
	return "", true
}

func checkCmdStdlibImport(isTest bool, impPath string) (string, bool) {
	if impPath == "unsafe" || impPath == "crypto/tls" {
		return fmt.Sprintf("组合根命令包禁止导入高危标准库 %q", impPath), false
	}
	if !isTest && (impPath == "os/exec" || isNetFamily(impPath)) {
		return fmt.Sprintf("组合根命令包生产代码禁止导入进程执行或网络标准库 %q", impPath), false
	}
	return "", true
}

func checkMigrateVaultStdlibImport(isTest bool, impPath string) (string, bool) {
	if impPath == "unsafe" || impPath == "syscall" || impPath == "os/exec" || isNetFamily(impPath) || impPath == "crypto/tls" {
		return fmt.Sprintf("internal/migrate/legacyvault 禁止导入系统、网络或高危标准库 %q", impPath), false
	}
	if !isTest && (isOSFamily(impPath) || isLogFamily(impPath) || impPath == "path/filepath") {
		return fmt.Sprintf("internal/migrate/legacyvault 生产代码禁止导入 OS、日志或路径标准库 %q", impPath), false
	}
	return "", true
}

func checkMigrateStdlibImport(isTest bool, impPath string) (string, bool) {
	if impPath == "unsafe" || impPath == "syscall" || impPath == "os/exec" || impPath == "crypto/tls" {
		return fmt.Sprintf("internal/migrate 禁止导入底层系统或高危标准库 %q", impPath), false
	}
	if !isTest && isNetFamily(impPath) {
		return fmt.Sprintf("internal/migrate 生产代码禁止导入网络标准库 %q", impPath), false
	}
	return "", true
}

func isEventsBannedStdlib(impPath string) bool {
	return isOSFamily(impPath) || isNetFamily(impPath) ||
		impPath == "crypto/tls" || impPath == "syscall" || impPath == "unsafe"
}

func isPureMemoryStdlibBanned(impPath string) bool {
	return isEventsBannedStdlib(impPath) || isGlobalBannedStdlib(impPath) || strings.HasPrefix(impPath, "math/rand/") ||
		slices.Contains([]string{"reflect", "math/rand", "crypto/rand", "path/filepath", "log", "flag", "mime", "embed"}, impPath)
}

func isDomainAllowedStdlib(basePath, impPath string) bool {
	if impPath == "crypto/sha1" {
		return matchBasePrefix(basePath, vetutil.ModulePrefix+"/core/domain/option")
	}
	if impPath == "runtime/secret" || impPath == "crypto/hmac" {
		return matchBasePrefix(basePath, vetutil.ModulePrefix+"/core/domain/secret")
	}
	return slices.Contains([]string{
		"bytes", "cmp", "crypto/sha256", "crypto/subtle", "encoding", "encoding/base64",
		"encoding/binary", "encoding/hex", "encoding/json/jsontext", "encoding/json/v2",
		"errors", "fmt", "hash", "io", "iter", "maps", "math", "math/bits", "net/netip",
		"path", "regexp", "slices", "sort", "strconv", "strings", "time", "unicode", "unicode/utf8", "unicode/utf16",
	}, impPath)
}

func isInternalI18nAllowedStdlib(impPath string) bool {
	return slices.Contains([]string{
		"bytes", "cmp", "context",
		"errors", "fmt", "io", "io/fs", "iter", "maps",
		"path", "slices", "strconv", "strings", "sync",
		"time", "unicode", "unicode/utf8",
	}, impPath)
}

func checkTermStyleStdlibImport(impPath string) (string, bool) {
	if slices.Contains([]string{
		"bytes", "errors", "fmt", "hash", "hash/fnv", "io",
		"slices", "strings", "unicode", "unicode/utf8",
	}, impPath) {
		return "", true
	}
	return fmt.Sprintf("internal/termstyle 禁止导入非纯内存/非白名单标准库 %q", impPath), false
}

func checkSharedLeafStdlibImport(src vetutil.PkgInfo, impPath string) (string, bool) {
	if (impPath == "runtime" || impPath == "runtime/debug") &&
		matchBasePrefix(src.BasePath, vetutil.ModulePrefix+"/internal/buildinfo") {
		return "", true
	}
	if slices.Contains([]string{
		"bytes", "cmp", "encoding/json/jsontext", "encoding/json/v2",
		"errors", "fmt", "io", "maps", "slices", "sort", "strconv", "strings",
		"unicode", "unicode/utf8",
	}, impPath) {
		return "", true
	}
	return fmt.Sprintf("共享纯叶包 %q 禁止导入非白名单标准库 %q", src.BasePath, impPath), false
}
