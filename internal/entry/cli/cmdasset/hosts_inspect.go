package cmdasset

import (
	"context"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type hostsResolveFlags struct {
	common     clikit.CommonFlags
	cliOpts    option.OptionLayer
	resolveDNS bool
	pos        []string
}

func runHostsResolve(ctx context.Context, rt *clikit.Runtime, args []string) int {
	f, err := parseHostsResolveFlags(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts", args)), err)
	}
	if f.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, HostsHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(f.common.JSON)
	if len(f.pos) != 1 || strings.TrimSpace(f.pos[0]) == "" {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "hosts resolve"), i18n.Int("count", 1), i18n.Str("usage", "<target>")))
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := assetfmt.RequireInventoryClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		res, err := client.ResolveTarget(ctx, engine.ResolveTargetRequest{
			Target:              f.pos[0],
			CLIOptions:          f.cliOpts,
			AllowDNSResolve:     f.resolveDNS,
			ProbeDNSAddress:     f.resolveDNS,
			AllowFullAdHocTier4: true,
		})
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderResolvedTarget(rt, res, jsonOut)
	})
}

func parseHostsResolveFlags(args []string) (hostsResolveFlags, error) {
	f := hostsResolveFlags{cliOpts: option.UnsetOptionLayer(), resolveDNS: true}
	cur := clikit.NewFlagCursor(args)
	for cur.HasNext() {
		done, err := parseHostsResolveToken(cur, &f)
		if err != nil {
			return f, err
		}
		if done || f.common.ShowHelp {
			break
		}
	}
	return f, nil
}

func parseHostsResolveToken(cur *clikit.FlagCursor, f *hostsResolveFlags) (bool, error) {
	tok := cur.Peek()
	if tok == "--" {
		cur.Next()
		f.pos = append(f.pos, cur.Rest()...)
		return true, nil
	}
	if consumed, err := clikit.TryConsumeCommonLongFlag(cur, &f.common); err != nil || consumed {
		return false, err
	}
	if strings.HasPrefix(tok, "--") {
		cur.Next()
		name, inlineVal, hasEq := clikit.SplitLongFlag(tok)
		if name == "resolve-dns" {
			v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
			f.resolveDNS = v
			return false, err
		}
		if name == "no-dns" {
			v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
			f.resolveDNS = !v
			return false, err
		}
		return false, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
	}
	if strings.HasPrefix(tok, "-") && tok != "-" {
		cur.Next()
		return false, parseResolveShortCluster(cur, tok[1:], &f.cliOpts, &f.common)
	}
	f.pos = append(f.pos, cur.Next())
	return false, nil
}

func parseResolveShortCluster(cur *clikit.FlagCursor, cluster string, layer *option.OptionLayer, common *clikit.CommonFlags) error {
	for i := 0; i < len(cluster); i++ {
		ch := cluster[i]
		if ch == 'h' {
			if cluster[i+1:] != "" {
				return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownShortFlag, i18n.BoundStr("flag", cluster))
			}
			common.ShowHelp = true
			return nil
		}
		handled, consumedRest, err := clikit.ApplyCommonSSHShortOption(cur, ch, cluster[i+1:], layer, &common.ConfigFile)
		if err != nil {
			return err
		}
		if handled {
			if consumedRest {
				return nil
			}
			continue
		}
		r, _ := utf8.DecodeRuneInString(cluster[i:])
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownShortFlag, i18n.BoundStr("flag", string(r)))
	}
	return nil
}

func runHostsValidateDAG(ctx context.Context, rt *clikit.Runtime, args []string) int {
	common, err := assetfmt.ParseCommonOnly(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts", args)), err)
	}
	if common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, HostsHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(common.JSON)
	initOpts := rt.EffectiveInitOptionsFromCommon(common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := assetfmt.RequireInventoryClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		rep, err := client.ValidateDAG(ctx, engine.InventoryQueryRequest{})
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderDAGReport(rt, rep, jsonOut)
	})
}

type secretRefCheckFlags struct {
	common  clikit.CommonFlags
	refRaw  string
	storeID string
}

func runHostsCheckSecretRefs(ctx context.Context, rt *clikit.Runtime, args []string) int {
	f, err := parseSecretRefCheckFlags(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts", args)), err)
	}
	if f.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, HostsHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(f.common.JSON)
	req, err := assetfmt.BuildSecretRefCheckReq(f.refRaw, f.storeID)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := assetfmt.RequireInventoryClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		refs, err := client.CheckSecretReferences(ctx, req)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderSecretRefCheck(rt, refs, jsonOut)
	})
}

func parseSecretRefCheckFlags(args []string) (secretRefCheckFlags, error) {
	var f secretRefCheckFlags
	err := assetfmt.ParseValueLongFlags(args, &f.common, func(name, val, rawTok string) error {
		switch name {
		case "ref":
			f.refRaw = val
		case "store":
			f.storeID = val
		default:
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
		}
		return nil
	})
	return f, err
}
