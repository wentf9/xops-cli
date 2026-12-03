package assetprof

import (
	"context"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type profileDeleteFlags struct {
	common    clikit.CommonFlags
	expRevRaw string
	delUnused bool
	reqUnref  bool
	pos       []string
}

func runProfileDelete(ctx context.Context, rt *clikit.Runtime, args []string, helpText func(*i18n.Localizer) string) int {
	f, err := parseProfileDeleteFlags(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts", args)), err)
	}
	if f.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, helpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(f.common.JSON)
	if len(f.pos) != 1 {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "hosts profiles delete"), i18n.Int("count", 1), i18n.Str("usage", "<id>")))
	}
	pid, err := inventory.ParseProfileID(f.pos[0])
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldProfileID)), i18n.BoundStr("value", f.pos[0])))
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.expRevRaw)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	req := engine.DeleteAssetRequest{
		ID: pid.String(), ExpectedRevision: expRev,
		DeleteUnusedSecrets: f.delUnused, RequireSecretsUnreferenced: f.reqUnref,
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, cErr := RequireInventoryProfileClient(runner)
		if cErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, cErr)
		}
		res, dErr := client.DeleteProfile(ctx, req)
		if dErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, dErr)
		}
		return RenderProfileMutation(rt, "delete_profile", i18n.KeyCLIHostsProfileDeleted, pid, res, jsonOut)
	})
}

func parseProfileDeleteFlags(args []string) (profileDeleteFlags, error) {
	var f profileDeleteFlags
	err := assetfmt.ParseLongFlags(args, &f.common, func(cur *clikit.FlagCursor, tok string) error {
		if strings.HasPrefix(tok, "--") {
			name, inlineVal, hasEq := clikit.SplitLongFlag(tok)
			switch name {
			case "expected-revision":
				val, pErr := cur.ConsumeLongValue(name, inlineVal, hasEq)
				f.expRevRaw = val
				return pErr
			case "delete-unused-secrets":
				v, pErr := clikit.ParseOptionalBool(name, inlineVal, hasEq)
				f.delUnused = v
				return pErr
			case "require-unreferenced":
				v, pErr := clikit.ParseOptionalBool(name, inlineVal, hasEq)
				f.reqUnref = v
				return pErr
			default:
				return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
			}
		}
		if strings.HasPrefix(tok, "-") && tok != "-" {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
		}
		f.pos = append(f.pos, tok)
		return nil
	})
	return f, err
}
