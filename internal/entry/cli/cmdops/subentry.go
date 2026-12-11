package cmdops

import (
	"context"
	"errors"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/internal/cliflag"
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
		ColorMode:       rt.EffectiveColorMode(),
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
	req := clikit.MCPStartRequest{
		InitOptions:           rt.EffectiveInitOptionsFromCommon(parsed.common),
		Locale:                rt.EffectiveLocale(),
		Overrides:             parsed.overrides,
		TransferRootRaw:       parsed.transferRootRaw,
		ArtifactRootRaw:       parsed.artifactRootRaw,
		UnlockVault:           parsed.unlockVault,
		UnlockStores:          parsed.unlockStores,
		UnlockPassphraseStdin: parsed.unlockPassphraseStdin,
		UnlockPassphraseEnv:   parsed.unlockPassphraseEnv,
		Stdin:                 rt.Stdin,
		Stdout:                rt.Stdout,
		Stderr:                rt.Stderr,
	}
	if err := rt.Hooks.RunMCP(ctx, req); err != nil {
		if errors.Is(err, clikit.ErrUsage) {
			return rt.Fail(clikit.ExitUsage, jsonOut, err)
		}
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	return clikit.ExitOK
}
