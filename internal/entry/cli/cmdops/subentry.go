package cmdops

import (
	"context"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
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
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("tui", args)), err)
	}
	if parsed.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, TUIHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(parsed.common.JSON)
	if jsonOut {
		return rt.Fail(clikit.ExitUsage, true, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInteractiveNoJSON, i18n.Str("mode", "tui")))
	}
	if rt.Hooks.RunTUI == nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, i18n.EF(clikit.ErrNotConfigured, i18n.KeyCLIHookNotConfigured, i18n.Str("hook", "RunTUI")))
	}
	req := clikit.TUIStartRequest{
		InitOptions:     rt.EffectiveInitOptions(parsed.common.ConfigFile, parsed.common.Policy),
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

func parseTUIArgs(args []string) (tuiArgs, error) {
	var out tuiArgs
	cur := clikit.NewFlagCursor(args)
	for cur.HasNext() {
		if err := parseTUIToken(cur, &out); err != nil {
			return tuiArgs{}, err
		}
		if out.common.ShowHelp {
			return out, nil
		}
	}
	return out, nil
}

func parseTUIToken(cur *clikit.FlagCursor, out *tuiArgs) error {
	if consumed, err := clikit.TryConsumeCommonLongFlag(cur, &out.common); err != nil || consumed {
		return err
	}
	tok := cur.Next()
	if tok == "-h" {
		out.common.ShowHelp = true
		return nil
	}
	if strings.HasPrefix(tok, "-F") {
		val, err := cur.ConsumeShortArg('F', tok[2:])
		if err != nil {
			return err
		}
		return clikit.SetConfigFile(&out.common.ConfigFile, val)
	}
	return applyTUILongFlag(cur, tok, out)
}

func applyTUILongFlag(cur *clikit.FlagCursor, rawTok string, out *tuiArgs) error {
	name, inlineVal, hasEq, isLong := clikit.ParseLongFlagName(rawTok)
	if !isLong {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", rawTok))
	}
	switch name {
	case "node":
		val, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
		out.initialNode = strings.TrimSpace(val)
		return err
	case "refresh":
		val, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
		if err != nil {
			return err
		}
		d, err := clikit.ParsePositiveDuration("--refresh", val)
		if err == nil {
			out.refresh = algebraic.Some(d)
		}
		return err
	case "no-alt-screen":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.noAltScreen = v
		return err
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
	}
}

// RunMCP 解析 `xops mcp [serve]` 参数并通过组合根注入的 AppConfig.RunMCP 回调启动 MCP 宿主入口（未注入严格失败关闭）。
func RunMCP(ctx context.Context, rt *clikit.Runtime, args []string) int {
	prefix, rest, err := clikit.ConsumeSubcommandPrefix(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(prefix.JSON || clikit.HasJSONFlagForCommand("mcp", args)), err)
	}
	rt = rt.WithPrefix(prefix)
	if prefix.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, MCPHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	parsed, err := parseMCPArgs(rest)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("mcp", rest)), err)
	}
	if parsed.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, MCPHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(parsed.common.JSON)
	if rt.Hooks.RunMCP == nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, i18n.EF(clikit.ErrNotConfigured, i18n.KeyCLIHookNotConfigured, i18n.Str("hook", "RunMCP")))
	}
	res := parsed.resolved
	req := clikit.MCPStartRequest{
		InitOptions:          rt.EffectiveInitOptions(parsed.common.ConfigFile, parsed.common.Policy),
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
