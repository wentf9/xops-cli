package assetfmt

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// RequireVaultMaintenanceClient 将 SessionRunner 断言为离线凭据库运维能力接口，缺失时失败关闭。
func RequireVaultMaintenanceClient(runner clikit.SessionRunner) (clikit.VaultMaintenanceClient, error) {
	c, ok := runner.(clikit.VaultMaintenanceClient)
	if !ok {
		return nil, i18n.EF(clikit.ErrUnsupportedRunner, i18n.KeyCLICapabilityRequired, i18n.Str("capability", "VaultMaintenanceClient"))
	}
	return c, nil
}

// RequireInventoryEnrollClient 将 SessionRunner 断言为三实体包写入、首连验证暂存与 MFA 登记能力接口，缺失时失败关闭。
func RequireInventoryEnrollClient(runner clikit.SessionRunner) (clikit.InventoryEnrollClient, error) {
	c, ok := runner.(clikit.InventoryEnrollClient)
	if !ok {
		return nil, i18n.EF(clikit.ErrUnsupportedRunner, i18n.KeyCLICapabilityRequired, i18n.Str("capability", "InventoryEnrollClient"))
	}
	return c, nil
}

// RequireHostProbeClient 将 SessionRunner 断言为远端 Shell/提权探测能力接口，缺失时失败关闭。
func RequireHostProbeClient(runner clikit.SessionRunner) (clikit.HostProbeClient, error) {
	c, ok := runner.(clikit.HostProbeClient)
	if !ok {
		return nil, i18n.EF(clikit.ErrUnsupportedRunner, i18n.KeyCLICapabilityRequired, i18n.Str("capability", "HostProbeClient"))
	}
	return c, nil
}

// ResolveLocalDirPath 将 CLI 目录标志解析为合法 pathalg.LocalDir（相对路径经注入 ResolveWorkDir 锚定，零 os/filepath 导入）。
func ResolveLocalDirPath(rt *clikit.Runtime, flagName, raw string) (dir pathalg.LocalDir, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return dir, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.BoundStr("flag", flagName), i18n.BoundStr("value", raw))
	}
	d, dErr := resolveDirCandidate(rt, trimmed)
	if dErr != nil {
		return dir, i18n.WrapS(clikit.ErrUsage, dErr, i18n.KeyCLIInvalidFlagValue, i18n.BoundStr("flag", flagName), i18n.BoundStr("value", raw))
	}
	return d, nil
}

func resolveDirCandidate(rt *clikit.Runtime, trimmed string) (out pathalg.LocalDir, err error) {
	if src, sErr := pathalg.ParseLocalSourcePath(trimmed); sErr == nil && src.IsAbs() {
		return pathalg.ParseLocalDir(src.String())
	}
	if rt == nil || rt.Hooks.ResolveWorkDir == nil || strings.HasPrefix(trimmed, "/") {
		return pathalg.ParseLocalDir(trimmed)
	}
	wd, wErr := rt.Hooks.ResolveWorkDir()
	if wErr != nil || !wd.IsValid() {
		return pathalg.ParseLocalDir(trimmed)
	}
	if trimmed == "." || trimmed == "./" {
		return wd, nil
	}
	rel := strings.TrimPrefix(strings.ReplaceAll(trimmed, `\`, "/"), "./")
	joined := strings.TrimRight(wd.String(), "/\\") + "/" + rel
	return pathalg.ParseLocalDir(joined)
}

// ResolveLocalFileDirAndDest 将本地文件路径拆分为 (父目录 LocalDir, 相对落点 LocalRootedDest)，供 --key-file 等沙箱写出使用。
func ResolveLocalFileDirAndDest(rt *clikit.Runtime, flagName, raw string) (dir pathalg.LocalDir, dest pathalg.LocalRootedDest, err error) {
	trimmed := strings.TrimSpace(raw)
	src, pErr := pathalg.ParseLocalSourcePath(trimmed)
	if pErr != nil {
		return dir, dest, i18n.WrapS(clikit.ErrUsage, pErr, i18n.KeyCLIInvalidFlagValue, i18n.BoundStr("flag", flagName), i18n.BoundStr("value", raw))
	}
	if src.IsAbs() {
		d, dErr := pathalg.ParseLocalRootedDest(src.Base())
		if dErr != nil {
			return dir, dest, i18n.WrapS(clikit.ErrUsage, dErr, i18n.KeyCLIInvalidFlagValue, i18n.BoundStr("flag", flagName), i18n.BoundStr("value", raw))
		}
		return src.Dir(), d, nil
	}
	wd, wErr := resolveWorkDirOrDot(rt)
	if wErr != nil {
		return dir, dest, wErr
	}
	rel := strings.TrimPrefix(strings.ReplaceAll(src.String(), `\`, "/"), "./")
	d, dErr := pathalg.ParseLocalRootedDest(rel)
	if dErr != nil {
		return dir, dest, i18n.WrapS(clikit.ErrUsage, dErr, i18n.KeyCLIInvalidFlagValue, i18n.BoundStr("flag", flagName), i18n.BoundStr("value", raw))
	}
	return wd, d, nil
}

func resolveWorkDirOrDot(rt *clikit.Runtime) (pathalg.LocalDir, error) {
	if rt != nil && rt.Hooks.ResolveWorkDir != nil {
		return rt.Hooks.ResolveWorkDir()
	}
	return pathalg.ParseLocalDir(".")
}
