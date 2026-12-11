package assetfmt

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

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
