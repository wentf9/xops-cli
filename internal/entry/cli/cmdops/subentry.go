package cmdops

import (
	"context"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type tuiArgs struct {
	common      clikit.CommonFlags
	initialNode string
	refresh     algebraic.Option[algebraic.Duration]
	noAltScreen bool
}

// RunTUI 解析 `xops tui` 参数并通过组合根注入的 AppConfig.RunTUI 回调启动终端工作台（未注入严格失败关闭）。
func RunTUI(ctx context.Context, rt *clikit.Runtime, args []string) int {
	parsed, err := parseTUIArgs(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(clispec.TUI(), args), err)
	}
	rt = rt.WithCommon(parsed.common)
	if parsed.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, TUIHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSONFromCommon(parsed.common)
	if jsonOut {
		return rt.Fail(clikit.ExitUsage, true, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInteractiveNoJSON, i18n.Str("mode", "tui")))
	}
	if rt.Hooks.RunTUI == nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, i18n.EF(clikit.ErrNotConfigured, i18n.KeyCLIHookNotConfigured, i18n.Str("hook", "RunTUI")))
	}
	req := clikit.TUIStartRequest{
		InitOptions:     rt.EffectiveInitOptionsFromCommon(parsed.common),
		Locale:          rt.EffectiveLocale(),
		InitialNode:     parsed.initialNode,
		RefreshInterval: parsed.refresh,
		NoAltScreen:     parsed.noAltScreen,
		Stdin:           rt.Stdin,
		Stdout:          rt.Stdout,
		Stderr:          rt.Stderr,
	}
	if err := rt.Hooks.RunTUI(ctx, req); err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	return clikit.ExitOK
}

// parseTUIArgs 委托 clispec.TUI() 与 cliflag.Parse 解析 `xops tui` 参数；
// 命中独立 `-h`/`--help` 时先于业务标志回放调用 clikit.ResolveHelpCommon 收口 `--lang`/`--json`（R-N7）。
func parseTUIArgs(args []string) (tuiArgs, error) {
	spec := clispec.TUI()
	parsed, err := cliflag.Parse(spec, args)
	if err != nil {
		return tuiArgs{}, err
	}
	if parsed.ShowHelp {
		helpCommon, hErr := clikit.ResolveHelpCommon(spec, args, clikit.CommonFlags{})
		if hErr != nil {
			return tuiArgs{}, hErr
		}
		return tuiArgs{common: helpCommon}, nil
	}
	var out tuiArgs
	for _, occ := range parsed.Occurrences {
		if err := applyTUIOccurrence(occ, &out); err != nil {
			return tuiArgs{}, err
		}
	}
	if len(parsed.Positionals) > 0 {
		return tuiArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", parsed.Positionals[0]))
	}
	return out, nil
}

func applyTUIOccurrence(occ cliflag.Occurrence, out *tuiArgs) error {
	if handled, err := clikit.ApplyCommonOccurrence(occ, &out.common); handled || err != nil {
		return err
	}
	switch occ.ID {
	case "node":
		out.initialNode = strings.TrimSpace(occ.Value)
		return nil
	case "refresh":
		d, err := clikit.ParsePositiveDuration("--refresh", occ.Value)
		if err == nil {
			out.refresh = algebraic.Some(d)
		}
		return err
	case "no-alt-screen":
		out.noAltScreen = occ.BoolVal
		return nil
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
	}
}

// RunMCP 解析 `xops mcp [serve]` 参数并通过组合根注入的 AppConfig.RunMCP 回调启动 MCP 宿主入口（未注入严格失败关闭）。
func RunMCP(ctx context.Context, rt *clikit.Runtime, args []string) int {
	parsed, err := parseMCPArgs(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(clispec.MCP(), args), err)
	}
	rt = rt.WithCommon(parsed.common)
	if parsed.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, MCPHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSONFromCommon(parsed.common)
	if rt.Hooks.RunMCP == nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, i18n.EF(clikit.ErrNotConfigured, i18n.KeyCLIHookNotConfigured, i18n.Str("hook", "RunMCP")))
	}
	res := parsed.resolved
	req := clikit.MCPStartRequest{
		InitOptions:          rt.EffectiveInitOptionsFromCommon(parsed.common),
		Locale:               rt.EffectiveLocale(),
		Transport:            res.Transport.String(),
		ListenAddr:           res.ListenAddr,
		PublicURL:            res.PublicURL,
		TokenRef:             res.Auth.TokenRef,
		TokenFile:            res.Auth.TokenFile.OrElse(""),
		TokenEnv:             res.Auth.TokenEnv.OrElse(""),
		TransferRoot:         res.TransferRoot,
		ArtifactRoot:         res.ArtifactRoot,
		AllowNonLoopbackHTTP: res.AllowNonLoopbackHTTP,
		HTTPAllowedOrigins:   res.HTTPAllowedOrigins,
		HTTPAllowedHosts:     res.HTTPAllowedHosts,
		Overrides:            parsed.overrides,
		Stdin:                rt.Stdin,
		Stdout:               rt.Stdout,
		Stderr:               rt.Stderr,
	}
	if err := rt.Hooks.RunMCP(ctx, req); err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	return clikit.ExitOK
}
